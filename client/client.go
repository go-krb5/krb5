// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package client provides a client library and methods for Kerberos 5 authentication.
package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/go-krb5/krb5/asn1tools"
	"github.com/go-krb5/krb5/config"
	"github.com/go-krb5/krb5/credentials"
	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/crypto/etype"
	"github.com/go-krb5/krb5/iana/errorcode"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/iana/patype"
	"github.com/go-krb5/krb5/keytab"
	"github.com/go-krb5/krb5/krberror"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
)

// Client side configuration and state.
type Client struct {
	Credentials *credentials.Credentials
	Config      *config.Config
	settings    *Settings
	sessions    *sessions
	cache       *Cache
	canonical   atomic.Pointer[canonicalPrincipal]
}

// NewWithPassword creates a new client from a password credential.
// Set the realm to empty string to use the default realm from config.
//
// MISS ASVS v5.0.0-6.3.3: Access should need more than one factor. The password is the only one, as neither PKINIT nor
// OTP pre-authentication is implemented.
func NewWithPassword(username, realm, password string, krb5conf *config.Config, settings ...func(*Settings)) *Client {
	creds := credentials.New(username, realmOrDefault(realm, krb5conf))

	return &Client{
		Credentials: creds.WithPassword(password),
		Config:      krb5conf,
		settings:    NewSettings(settings...),
		sessions: &sessions{
			Entries: make(map[string]*session),
		},
		cache: NewCache(),
	}
}

// NewWithKeytab creates a new client from a keytab credential.
// Set the realm to empty string to use the default realm from config.
//
// ASVS v5.0.0-13.2.1: A service authenticates with an account of its own, whose long-term key is only used to get
// tickets of a limited lifetime.
func NewWithKeytab(username, realm string, kt *keytab.Keytab, krb5conf *config.Config, settings ...func(*Settings)) *Client {
	creds := credentials.New(username, realmOrDefault(realm, krb5conf))

	return &Client{
		Credentials: creds.WithKeytab(kt),
		Config:      krb5conf,
		settings:    NewSettings(settings...),
		sessions: &sessions{
			Entries: make(map[string]*session),
		},
		cache: NewCache(),
	}
}

func realmOrDefault(realm string, krb5conf *config.Config) string {
	if realm == "" && krb5conf != nil {
		return krb5conf.LibDefaults.DefaultRealm
	}

	return realm
}

// NewFromCCache create a client from a populated client cache.
//
// WARNING: A client created from CCache does not automatically renew TGTs and a failure will occur after the TGT expires.
func NewFromCCache(c *credentials.CCache, krb5conf *config.Config, settings ...func(*Settings)) (*Client, error) {
	cl := &Client{
		Credentials: c.GetClientCredentials(),
		Config:      krb5conf,
		settings:    NewSettings(settings...),
		sessions: &sessions{
			Entries: make(map[string]*session),
		},
		cache: NewCache(),
	}
	spn := types.PrincipalName{
		NameType:   nametype.KRB_NT_SRV_INST,
		NameString: []string{"krbtgt", c.DefaultPrincipal.Realm},
	}

	cred, ok := c.GetEntry(spn)
	if !ok {
		return cl, errors.New("TGT not found in CCache")
	}

	var tgt messages.Ticket

	err := tgt.Unmarshal(cred.Ticket)
	if err != nil {
		return cl, fmt.Errorf("TGT bytes in cache are not valid: %w", err)
	}

	// The ticket flags and addresses are carried into the session alongside the times and the key. They are what
	// ForwardedTGT consults to decide whether the TGT can be forwarded at all, and whether the forwarding request
	// carries addresses, so a session built from a ccache has to answer those questions as well as one built by an
	// AS exchange in addSession.
	cl.sessions.Entries[c.DefaultPrincipal.Realm] = &session{
		realm:      c.DefaultPrincipal.Realm,
		authTime:   cred.AuthTime,
		startTime:  cred.StartTime,
		endTime:    cred.EndTime,
		renewTill:  cred.RenewTill,
		tgt:        tgt,
		sessionKey: cred.Key,
		flags:      cred.TicketFlags,
		addresses:  types.HostAddresses(cred.Addresses),
	}
	for _, cred := range c.GetEntries() {
		var tkt messages.Ticket

		err = tkt.Unmarshal(cred.Ticket)
		if err != nil {
			return cl, fmt.Errorf("cache entry ticket bytes are not valid: %w", err)
		}

		cl.cache.addEntry(
			tkt,
			cred.AuthTime,
			cred.StartTime,
			cred.EndTime,
			cred.RenewTill,
			cred.Key,
			// A ccache records no PA-SUPPORTED-ENCTYPES, so the application server's advertised encryption
			// types are unknown for tickets loaded from one.
			0,
			cred.TicketFlags,
		)
	}

	return cl, nil
}

// Key returns the client's encryption key for the specified encryption type and its kvno (kvno of zero will find latest).
// The key can be retrieved either from the keytab or generated from the client's password.
// If the client has both a keytab and a password defined the keytab is favoured as the source for the key
// A KRBError can be passed in the event the KDC returns one of type KDC_ERR_PREAUTH_REQUIRED or KDC_ERR_PREAUTH_FAILED
// and is required to derive the key for pre-authentication from the client's password. If a KRBError is not
// available, pass nil to this argument. The error's salt and string-to-key parameters are used for that call only.
// Without an error, the parameters that decrypted the last verified AS_REP are used, since a KDC only sends them when
// it asks for pre-authentication, and an unauthenticated KRBError must not decide the key of a later request.
//
// ASVS v5.0.0-9.1.1: The parameters for later logins come from a reply that has been verified, not from an
// unauthenticated error.
func (cl *Client) Key(etype etype.EType, kvno int, krberr *messages.KRBError) (types.EncryptionKey, int, error) {
	if cl.Credentials.HasKeytab() && etype != nil {
		return cl.Credentials.Keytab().GetEncryptionKey(cl.Credentials.CName(), cl.Credentials.Domain(), kvno, etype.GetETypeID())
	} else if cl.Credentials.HasPassword() {
		// ASVS v5.0.0-11.2.5: The default salt comes from the identity of the client, not from the error of the KDC.
		cname, realm := cl.Credentials.CName(), cl.Credentials.Domain()
		pas := cl.settings.preAuthPAData.load(cname, realm)

		if krberr != nil && len(krberr.EData) > 0 &&
			(krberr.ErrorCode == errorcode.KDC_ERR_PREAUTH_REQUIRED || krberr.ErrorCode == errorcode.KDC_ERR_PREAUTH_FAILED) {
			pas = nil

			err := pas.Unmarshal(krberr.EData)
			if err != nil {
				return types.EncryptionKey{}, 0, fmt.Errorf("could not get PAData from KRBError to generate key from password: %w", err)
			}

			// RFC 4120 Section 5.2.7.3: "clients SHOULD ignore a PA-PW-SALT accompanying a KRB-ERROR message that
			// requests additional pre-authentication". https://www.rfc-editor.org/rfc/rfc4120#section-5.2.7.3
			//
			// ASVS v5.0.0-2.2.1: Input that RFC 4120 says to ignore, as nothing authenticates it, is removed.
			pas = slices.DeleteFunc(pas, func(pa types.PAData) bool { return pa.PADataType == patype.PA_PW_SALT })
		}

		// RFC 4120 Section 3.1: "the contents of the KRB_ERROR message are not integrity-protected", so the
		// principal and realm the error names are the attacker's choice wherever it can be substituted. Only
		// the explicit salt in the pre-authentication data is taken from it; the default salt comes from the
		// identity this client is authenticating as, so an attacker cannot pick the salt the password is
		// stretched with.
		key, _, err := crypto.GetKeyFromPassword(cl.Credentials.Password(), cname, realm, etype.GetETypeID(),
			paDataForEType(pas, etype.GetETypeID()))

		return key, 0, err
	}

	return types.EncryptionKey{}, 0, errors.New("credential has neither keytab or password to generate key")
}

// ASVS v5.0.0-9.1.2: A reply cannot switch the key to another encryption type than the one chosen.
func paDataForEType(pas types.PADataSequence, etypeID int32) types.PADataSequence {
	var out types.PADataSequence

	for _, pa := range pas {
		switch pa.PADataType {
		case patype.PA_ETYPE_INFO2:
			info, err := pa.GetETypeInfo2()
			if err != nil {
				out = append(out, pa)
				continue
			}

			for _, e := range info {
				if e.EType == etypeID {
					out = appendETypeInfo(out, pa.PADataType, types.ETypeInfo2{e})
					break
				}
			}
		case patype.PA_ETYPE_INFO:
			info, err := pa.GetETypeInfo()
			if err != nil {
				out = append(out, pa)
				continue
			}

			for _, e := range info {
				if e.EType == etypeID {
					out = appendETypeInfo(out, pa.PADataType, types.ETypeInfo{e})
					break
				}
			}
		default:
			out = append(out, pa)
		}
	}

	return out
}

func appendETypeInfo(pas types.PADataSequence, paType int32, info any) types.PADataSequence {
	b, err := asn1tools.Marshal(info)
	if err != nil {
		return pas
	}

	return append(pas, types.PAData{PADataType: paType, PADataValue: b})
}

// IsConfigured indicates if the client has the values required set.
func (cl *Client) IsConfigured() (bool, error) {
	if cl.Credentials.UserName() == "" {
		return false, errors.New("client does not have a username")
	}

	if cl.Credentials.Domain() == "" {
		return false, errors.New("client does not have a define realm")
	}
	// Client needs to have either a password, keytab or a session already (later when loading from CCache).
	if !cl.Credentials.HasPassword() && !cl.Credentials.HasKeytab() {
		authTime, _, _, _, err := cl.sessionTimes(cl.Credentials.Domain())
		if err != nil || authTime.IsZero() {
			return false, errors.New("client has neither a keytab nor a password set and no session")
		}
	}

	if !cl.Config.LibDefaults.DNSLookupKDC {
		for _, r := range cl.Config.Realms {
			if r.Realm == cl.Credentials.Domain() {
				if len(r.KDC) > 0 {
					return true, nil
				}

				return false, errors.New("client krb5 config does not have any defined KDCs for the default realm")
			}
		}
	}

	return true, nil
}

// Login the client with the KDC via an AS exchange.
func (cl *Client) Login() error {
	if ok, err := cl.IsConfigured(); !ok {
		return err
	}

	if !cl.Credentials.HasPassword() && !cl.Credentials.HasKeytab() {
		_, endTime, _, _, err := cl.sessionTimes(cl.Credentials.Domain())
		if err != nil {
			return krberror.Errorf(err, krberror.KRBMsgError, "no user credentials available and error getting any existing session")
		}

		// ASVS v5.0.0-7.3.2, v5.0.0-9.2.1: A ticket granting ticket is not used after it has expired.
		if time.Now().UTC().After(endTime) {
			return krberror.New(krberror.KRBMsgError, "cannot login, no user credentials available and no valid existing session")
		}
		// no credentials but there is a session with tgt already.
		return nil
	}

	ASReq, err := messages.NewASReqForTGT(cl.Credentials.Domain(), cl.Config, cl.Credentials.CName())
	if err != nil {
		return krberror.Errorf(err, krberror.KRBMsgError, "error generating new AS_REQ")
	}

	ASRep, err := cl.ASExchange(cl.Credentials.Domain(), ASReq, 0)
	if err != nil {
		return err
	}

	cl.setPrincipal(ASRep)

	// The ticket granting service can be named by the realm that was asked for, where the client's realm has another name.
	cl.addSessionFor(ASRep.CRealm, ASRep.Ticket, ASRep.DecryptedEncPart)

	return nil
}

// AffirmLogin will only perform an AS exchange with the KDC if the client does not already have a TGT.
func (cl *Client) AffirmLogin() (err error) {
	_, endTime, _, _, err := cl.sessionTimes(cl.principal().realm)
	if err != nil || time.Now().UTC().After(endTime) {
		if err = cl.Login(); err != nil {
			return fmt.Errorf("could not get valid TGT for client's realm: %w", err)
		}
	}

	return nil
}

// realmLogin obtains or renews a TGT and establishes a session for the realm specified.
func (cl *Client) realmLogin(realm string) (err error) {
	if realm == cl.principal().realm {
		if err = cl.Login(); err != nil {
			return err
		}
	} else if err = cl.AffirmLogin(); err != nil {
		return err
	}

	// The KDC may have referred the client to another realm when it logged in.
	home := cl.principal().realm
	if realm == home {
		return nil
	}

	tgt, skey, err := cl.sessionTGT(home)
	if err != nil {
		return err
	}

	spn := types.PrincipalName{
		NameType:   nametype.KRB_NT_SRV_INST,
		NameString: []string{"krbtgt", realm},
	}

	_, tgsRep, err := cl.TGSREQGenerateAndExchange(spn, home, tgt, skey, false)
	if err != nil {
		return err
	}

	cl.addSession(tgsRep.Ticket, tgsRep.DecryptedEncPart)

	return nil
}

// Destroy stops the auto-renewal of all sessions and removes the sessions and cache entries from the client.
//
// ASVS v5.0.0-7.4.1: A session can be ended, which stops its renewal and removes its tickets and credentials from the
// client.
//
// MISS ASVS v5.0.0-14.2.7: Sensitive data should be deleted when it is no longer needed. The keys and the password are
// released to the garbage collector but not overwritten.
//
// UNAVOIDABLE MISS ASVS v5.0.0-7.4.1: A session should not be usable after it is ended. Tickets that were issued stay
// valid until they expire, since Kerberos has no revocation.
func (cl *Client) Destroy() {
	creds := credentials.New("", "")

	cl.sessions.destroy()
	cl.cache.clear()
	// MISS ASVS v5.0.0-15.4.1: Shared state should be synchronized. This field is replaced without a lock while other
	// goroutines, such as those that renew sessions, can read it.
	cl.Credentials = creds
	cl.Log("client destroyed")
}

// Diagnostics runs a set of checks that the client is properly configured and writes details to the io.Writer provided.
func (cl *Client) Diagnostics(w io.Writer) error {
	cl.Print(w)

	var errs []string

	if cl.Credentials.HasKeytab() {
		var loginRealmEncTypes []int32

		for _, e := range cl.Credentials.Keytab().Entries {
			if e.Principal.Realm == cl.Credentials.Realm() {
				loginRealmEncTypes = append(loginRealmEncTypes, e.Key.KeyType)
			}
		}

		for _, et := range cl.Config.LibDefaults.DefaultTktEnctypeIDs {
			var etInKt bool

			for _, val := range loginRealmEncTypes {
				if val == et {
					etInKt = true
					break
				}
			}

			if !etInKt {
				errs = append(errs, fmt.Sprintf("default_tkt_enctypes specifies %d but this enctype is not available in the client's keytab", et))
			}
		}

		for _, et := range cl.Config.LibDefaults.PreferredPreauthTypes {
			var etInKt bool

			for _, val := range loginRealmEncTypes {
				if int(val) == et {
					etInKt = true
					break
				}
			}

			if !etInKt {
				errs = append(errs, fmt.Sprintf("preferred_preauth_types specifies %d but this enctype is not available in the client's keytab", et))
			}
		}
	}

	udpCnt, udpKDC, err := cl.Config.GetKDCs(cl.Credentials.Realm(), false)
	if err != nil {
		errs = append(errs, fmt.Sprintf("error when resolving KDCs for UDP communication: %v", err))
	}

	if udpCnt < 1 {
		errs = append(errs, "no KDCs resolved for communication via UDP.")
	} else {
		b, _ := json.MarshalIndent(&udpKDC, "", "  ")
		fmt.Fprintf(w, "UDP KDCs: %s\n", string(b))
	}

	tcpCnt, tcpKDC, err := cl.Config.GetKDCs(cl.Credentials.Realm(), true)
	if err != nil {
		errs = append(errs, fmt.Sprintf("error when resolving KDCs for TCP communication: %v", err))
	}

	if tcpCnt < 1 {
		errs = append(errs, "no KDCs resolved for communication via TCP.")
	} else {
		b, _ := json.MarshalIndent(&tcpKDC, "", "  ")
		fmt.Fprintf(w, "TCP KDCs: %s\n", string(b))
	}

	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "\n"))
	}

	return nil
}

// Print writes the details of the client to the io.Writer provided.
//
// ASVS v5.0.0-14.2.6, v5.0.0-16.2.5: Passwords, keys and tickets are left out of the diagnostics.
func (cl *Client) Print(w io.Writer) {
	c, _ := cl.Credentials.JSON()
	fmt.Fprintf(w, "Credentials:\n%s\n", c)

	s, _ := cl.sessions.JSON()
	fmt.Fprintf(w, "TGT Sessions:\n%s\n", s)

	c, _ = cl.cache.JSON()
	fmt.Fprintf(w, "Service ticket cache:\n%s\n", c)

	s, _ = cl.settings.JSON()
	fmt.Fprintf(w, "Settings:\n%s\n", s)

	j, _ := cl.Config.JSON()
	fmt.Fprintf(w, "Krb5 config:\n%s\n", j)

	k, _ := cl.Credentials.Keytab().JSON()
	fmt.Fprintf(w, "Keytab:\n%s\n", k)
}
