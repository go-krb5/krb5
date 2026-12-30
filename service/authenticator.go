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
// ASVS v5.0.0-13.2.6 (L3 / NONE): the client settings given here are stored but never used, so neither is a dialer in
// them.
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
// ASVS v5.0.0-11.7.2 (L3 / NONE): the header with the password is kept for as long as this value is.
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
// ASVS v5.0.0-6.3.1 (L1 / SCOPE): there is no limit for attempts. Limit their rate before this, and set a lockout in
// the KDC.
// ASVS v5.0.0-6.3.3 (L2 / NONE): the password is the only factor.
// ASVS v5.0.0-16.3.1 (L2 / NONE): neither success nor failure is logged, so the caller has to.
// RFC7617 §4 (SHOULD / NONE): Basic should not be used without TLS. This gets only the value of the header, so the
// caller has to check the connection.
func (a KRB5BasicAuthenticator) Authenticate() (i identity.Identity, ok bool, err error) {
	a.realm, a.username, a.password, err = parseBasicHeaderValue(a.BasicHeaderValue)
	if err != nil {
		err = fmt.Errorf("could not parse basic authentication header: %w", err)
		return
	}

	// ASVS v5.0.0-1.3.6 (L2 / PARTIAL): the realm is from the header, and by default DNS finds a KDC for any realm. Set
	// dns_lookup_kdc = false, or check the realm first.
	cl := client.NewWithPassword(a.username, a.realm, a.password, a.clientConfig)
	// ASVS v5.0.0-7.4.1 (L1 / FULL): the tickets of the user are removed from the client when it is done.
	defer cl.Destroy()

	err = cl.Login()
	if err != nil {
		// Username and/or password could be wrong.
		//
		// ASVS v5.0.0-6.3.8 (L3 / SCOPE): the KDC says whether the user exists, and this error includes that. Don't
		// send it to the client.
		// ASVS v5.0.0-16.5.1 (L2 / SCOPE): the error has details of the KDC. Send a generic message instead.
		err = fmt.Errorf("error with user credentials during login: %w", err)
		return
	}

	tkt, key, err := cl.GetServiceTicket(a.serviceSettings.SName())
	if err != nil {
		err = fmt.Errorf("could not get service ticket: %w", err)
		return
	}

	// ASVS v5.0.0-6.8.2 (L2 / FULL): the ticket has to be sealed with the key of this service, so a spoofed KDC can't
	// accept a wrong password.
	// RFC4120 §3.1.5 (MUST / FULL): the user is verified with a ticket for the service, which is decrypted with the key
	// of the service.
	err = tkt.DecryptEncPart(a.serviceSettings.Keytab, a.serviceSettings.KeytabPrincipal())
	if err != nil {
		err = fmt.Errorf("could not decrypt service ticket: %w", err)
		return
	}

	// Only the ticket's encrypted part is sealed by the KDC; the replies that carried it are not proof of anything
	// when the KDC traffic can be spoofed, so the ticket itself must name this user and be current. The session key
	// shows that the replies came from whoever the ticket was issued to, rather than that it was seen on the network.
	//
	// ASVS v5.0.0-2.2.3 (L2 / FULL): the reply has to have the same key as the ticket.
	// ASVS v5.0.0-11.2.4 (L3 / FULL): the keys are compared in constant time.
	if tkt.DecryptedEncPart.Key.KeyType != key.KeyType || subtle.ConstantTimeCompare(tkt.DecryptedEncPart.Key.KeyValue, key.KeyValue) != 1 {
		err = errors.New("the session key of the service ticket is not the one the KDC replied with")
		return
	}

	// ASVS v5.0.0-2.2.3 (L2 / FULL): the ticket has to be for the user that logged in.
	// ASVS v5.0.0-6.8.1 (L2 / FULL): the realm of the user has to match as well as the name.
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

	// ASVS v5.0.0-9.2.1 (L1 / FULL): the ticket has to be within its validity time.
	if _, err = tkt.Valid(a.serviceSettings.MaxClockSkew()); err != nil {
		err = fmt.Errorf("service ticket is not valid: %w", err)
		return
	}

	// RFC 4120 Section 2.7 requires this of whoever accepts a ticket: https://www.rfc-editor.org/rfc/rfc4120#section-2.7
	//
	// ASVS v5.0.0-6.8.1 (L2 / FULL): a realm on the way can't vouch for a user of another realm unless it is trusted
	// to. AcceptUncheckedTransitedRealms turns this off.
	if err = tkt.VerifyTransited(ticketOptions(a.serviceSettings)...); err != nil {
		err = fmt.Errorf("service ticket is not acceptable: %w", err)
		return
	}

	if err = tkt.VerifyAuthorizationData(ticketOptions(a.serviceSettings)...); err != nil {
		err = fmt.Errorf("service ticket is not acceptable: %w", err)
		return
	}

	// ASVS v5.0.0-7.3.2 (L2 / NONE): the end time of the ticket isn't set on the credentials, so these never expire.
	cl.Credentials.SetAuthTime(time.Now().UTC())
	cl.Credentials.SetAuthenticated(true)

	if err = setPACCredentials(&tkt, cl.Credentials, a.serviceSettings); err != nil {
		err = fmt.Errorf("error processing PAC: %w", err)
		return
	}

	ok = true
	i = cl.Credentials

	return
}

// Mechanism returns the authentication mechanism.
func (a KRB5BasicAuthenticator) Mechanism() string {
	return "Kerberos Basic"
}

func parseBasicHeaderValue(s string) (domain, username, password string, err error) {
	// ASVS v5.0.0-1.1.1 (L2 / FULL): the value is decoded once, before it is split.
	// RFC7617 §2 (INFO / FULL): the credentials are decoded from base64. The value has to be given without the name of
	// the scheme.
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return domain, username, password, err
	}

	// RFC7617 §2 (INFO / FULL): the first colon ends the name of the user, and any other is part of the password.
	vc := strings.SplitN(string(b), ":", 2)
	if len(vc) != 2 {
		return domain, username, password,
			errors.New("basic authentication header value does not contain a colon separating the user name from the password")
	}

	// ASVS v5.0.0-6.2.8 (L1 / FULL): the password is used exactly as it was received.
	// RFC7617 §2 (MUST / NONE): the name and the password must not have control characters. They are not refused.
	// RFC7617 §2.1 (MUST / FULL): every character is supported in a password, as its bytes are not changed.
	password = vc[1]
	// Domain and username can be specified in 2 formats:
	// <Username> - no domain specified
	// <Domain>\<Username>
	// <Username>@<Domain>.
	//
	// RFC7617 §2.1 (MUST / PARTIAL): every character except a colon should be supported in the name of a user. A
	// backslash or an at sign separates it from the realm instead.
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
