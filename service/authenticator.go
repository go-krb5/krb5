// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-krb5/x/identity"

	"github.com/go-krb5/krb5/client"
	"github.com/go-krb5/krb5/config"
	"github.com/go-krb5/krb5/credentials"
)

// NewKRB5BasicAuthenticator creates a new NewKRB5BasicAuthenticator.
//
// MISS ASVS v5.0.0-13.2.6: Connections should be used as configured. The client settings given here are stored but
// never used.
func NewKRB5BasicAuthenticator(headerVal string, krb5conf *config.Config, serviceSettings *Settings, clientSettings *client.Settings) KRB5BasicAuthenticator {
	return KRB5BasicAuthenticator{
		BasicHeaderValue: headerVal,
		clientConfig:     krb5conf,
		serviceSettings:  serviceSettings,
		clientSettings:   clientSettings,
	}
}

// KRB5BasicAuthenticator implements krb5.com/jcmturner/goidentity.Authenticator interface.
// It takes username and password so can be used for basic authentication.
//
// MISS ASVS v5.0.0-11.7.2: Secrets should be exposed as briefly as possible. The header with the password is kept for
// as long as this value is.
type KRB5BasicAuthenticator struct {
	BasicHeaderValue string
	serviceSettings  *Settings
	clientSettings   *client.Settings
	clientConfig     *config.Config
	realm            string
	username         string
	password         string
}

// Authenticate and return the identity. The boolean indicates if the authentication was successful.
//
// MISS ASVS v5.0.0-6.3.1: Guessing of passwords should be limited. There is no limit here, only what the KDC and the
// application have.
//
// MISS ASVS v5.0.0-6.3.3: Access should need more than one factor. This only needs the password.
//
// MISS ASVS v5.0.0-16.3.1: Authentication attempts should be logged. Neither success nor failure is, so the caller has
// to.
func (a KRB5BasicAuthenticator) Authenticate() (i identity.Identity, ok bool, err error) {
	a.realm, a.username, a.password, err = parseBasicHeaderValue(a.BasicHeaderValue)
	if err != nil {
		err = fmt.Errorf("could not parse basic authentication header: %w", err)
		return
	}

	// DEFAULT MISS ASVS v5.0.0-1.3.6, v5.0.0-13.2.4: Untrusted data should not decide where connections are made. The
	// realm is from the header, and dns_lookup_kdc, which is enabled by default, has the KDC of any realm looked up.
	// Disable it or check the realm first.
	cl := client.NewWithPassword(a.username, a.realm, a.password, a.clientConfig)
	// ASVS v5.0.0-7.4.1: The tickets of the user are removed from the client when it is done.
	defer cl.Destroy()

	err = cl.Login()
	if err != nil {
		// Username and/or password could be wrong.
		//
		// MISS ASVS v5.0.0-6.3.8, v5.0.0-16.5.1: It should not be possible to tell whether a user exists. The error of
		// the KDC, which can say so, is included. Do not send it to the client.
		err = fmt.Errorf("error with user credentials during login: %w", err)
		return
	}

	tkt, key, err := cl.GetServiceTicket(a.serviceSettings.SName())
	if err != nil {
		err = fmt.Errorf("could not get service ticket: %w", err)
		return
	}

	// ASVS v5.0.0-6.8.2, v5.0.0-9.1.1, v5.0.0-9.1.3: The ticket shows that the KDC is genuine, since only it and this
	// service have the key. A spoofed KDC cannot accept a wrong password.
	err = tkt.DecryptEncPart(a.serviceSettings.Keytab, a.serviceSettings.KeytabPrincipal())
	if err != nil {
		err = fmt.Errorf("could not decrypt service ticket: %w", err)
		return
	}

	// Only the ticket's encrypted part is sealed by the KDC; the replies that carried it are not proof of anything
	// when the KDC traffic can be spoofed, so the ticket itself must name this user and be current. The session key
	// shows that the replies came from whoever the ticket was issued to, rather than that it was seen on the network.
	//
	// ASVS v5.0.0-2.2.3, v5.0.0-11.2.4: The reply has to belong to the ticket. The keys are compared in constant time.
	if tkt.DecryptedEncPart.Key.KeyType != key.KeyType || subtle.ConstantTimeCompare(tkt.DecryptedEncPart.Key.KeyValue, key.KeyValue) != 1 {
		err = errors.New("the session key of the service ticket is not the one the KDC replied with")
		return
	}

	// ASVS v5.0.0-2.2.3, v5.0.0-6.8.1: The ticket has to be for the user and realm that logged in.
	if cname, crealm := cl.Principal(); !tkt.DecryptedEncPart.CName.Equal(cname) || tkt.DecryptedEncPart.CRealm != crealm {
		err = fmt.Errorf("service ticket was issued to %s@%s, not %s@%s", tkt.DecryptedEncPart.CName.PrincipalNameString(),
			tkt.DecryptedEncPart.CRealm, cname.PrincipalNameString(), crealm)

		return
	}

	// If canonicalization is requested, the name that the reply gives can be another than the user gave, and nothing
	// but the ticket vouches for it. The identity is therefore the one in the ticket, and never the one that was typed.
	if !tkt.DecryptedEncPart.CName.Equal(cl.Credentials.CName()) || tkt.DecryptedEncPart.CRealm != cl.Credentials.Realm() {
		cl.Credentials = credentials.NewFromPrincipalName(tkt.DecryptedEncPart.CName, tkt.DecryptedEncPart.CRealm)
	}

	// ASVS v5.0.0-9.2.1: The ticket has to be within its validity time.
	if _, err = tkt.Valid(a.serviceSettings.MaxClockSkew()); err != nil {
		err = fmt.Errorf("service ticket is not valid: %w", err)
		return
	}

	// RFC 4120 Section 2.7 requires this of whoever accepts a ticket: https://www.rfc-editor.org/rfc/rfc4120#section-2.7
	//
	// ASVS v5.0.0-6.8.1: A realm in between cannot vouch for a user of another realm unless it is trusted to.
	if err = tkt.VerifyTransited(transitedOptions(a.serviceSettings)...); err != nil {
		err = fmt.Errorf("service ticket is not acceptable: %w", err)
		return
	}

	// MISS ASVS v5.0.0-7.3.2: A session should have an absolute maximum lifetime. The end time of the ticket isn't set
	// on the credentials, so these never expire.
	cl.Credentials.SetAuthTime(time.Now().UTC())
	cl.Credentials.SetAuthenticated(true)

	// ASVS v5.0.0-6.8.2: The signature of the PAC is validated before its claims are used.
	isPAC, pac, err := tkt.GetPACType(a.serviceSettings.Keytab, a.serviceSettings.KeytabPrincipal(), a.serviceSettings.Logger())
	if isPAC && err != nil {
		err = fmt.Errorf("error processing PAC: %w", err)
		return
	}

	if isPAC {
		// There is a valid PAC. Adding attributes to creds.
		cl.Credentials.SetADCredentials(credentials.ADCredentials{
			GroupMembershipSIDs: pac.KerbValidationInfo.GetGroupMembershipSIDs(),
			LogOnTime:           pac.KerbValidationInfo.LogOnTime.Time(),
			LogOffTime:          pac.KerbValidationInfo.LogOffTime.Time(),
			PasswordLastSet:     pac.KerbValidationInfo.PasswordLastSet.Time(),
			EffectiveName:       pac.KerbValidationInfo.EffectiveName.Value,
			FullName:            pac.KerbValidationInfo.FullName.Value,
			UserID:              int(pac.KerbValidationInfo.UserID),
			PrimaryGroupID:      int(pac.KerbValidationInfo.PrimaryGroupID),
			LogonServer:         pac.KerbValidationInfo.LogonServer.Value,
			LogonDomainName:     pac.KerbValidationInfo.LogonDomainName.Value,
			LogonDomainID:       pac.KerbValidationInfo.LogonDomainID.String(),
		})
	}

	ok = true
	i = cl.Credentials

	return
}

// Mechanism returns the authentication mechanism.
func (a KRB5BasicAuthenticator) Mechanism() string {
	return "Kerberos Basic"
}

// parseBasicHeaderValue splits a base64 encoded HTTP Basic credential into its realm, user name and password.
func parseBasicHeaderValue(s string) (domain, username, password string, err error) {
	// ASVS v5.0.0-1.1.1: The value is decoded once, before it is processed.
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return domain, username, password, err
	}

	vc := strings.SplitN(string(b), ":", 2)
	if len(vc) != 2 {
		return domain, username, password,
			errors.New("basic authentication header value does not contain a colon separating the user name from the password")
	}

	// ASVS v5.0.0-6.2.8: The password is used exactly as it was received.
	password = vc[1]
	// Domain and username can be specified in 2 formats:
	// <Username> - no domain specified
	// <Domain>\<Username>
	// <Username>@<Domain>.
	switch {
	case strings.Contains(vc[0], `\`):
		u := strings.SplitN(vc[0], `\`, 2)
		domain = u[0]
		username = u[1]
	case strings.Contains(vc[0], `@`):
		u := strings.SplitN(vc[0], `@`, 2)
		domain = u[1]
		username = u[0]
	default:
		username = vc[0]
	}

	return domain, username, password, nil
}
