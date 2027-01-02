// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package client

import (
	stdcrypto "crypto"
	"crypto/tls"
	"crypto/x509"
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
	"github.com/go-krb5/krb5/iana/flags"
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
	anonymous   bool

	// The realm of the ticket granting ticket of an anonymous client from a credential cache, which its own doesn't name.
	cacheRealm string
}

// NewWithPassword creates a new client from a password credential.
// Set the realm to empty string to use the default realm from config.
//
// ASVS v5.0.0-6.3.3 (L2 / NONE): the password is the only factor, as OTP isn't implemented. Use
// NewWithCertificate with a key in hardware instead.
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
// ASVS v5.0.0-13.2.1 (L2 / FULL): a service has an account of its own, whose long-term key is only used to get tickets
// with a limited lifetime.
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

// NewAnonymous creates a new client that logs in without an identity, with anonymous PKINIT. Its tickets are for
// WELLKNOWN/ANONYMOUS@WELLKNOWN:ANONYMOUS. It is meant for FASTArmor, where the host has no key of its own:
//
//	host, err := client.NewAnonymous("EXAMPLE.COM", anchors, cfg)
//	cl := client.NewWithPassword("user", "EXAMPLE.COM", password, cfg, client.FASTArmor(host))
//
// The KDC has to allow it, and shows who it is with its certificate. See NewWithCertificate for the anchors, and for what that
// certificate has to have. The settings for PKINIT apply here as well.
//
// RFC8062 §4 (INFO / PARTIAL): an anonymous ticket comes from anonymous PKINIT. There is no setting for a client with an
// identity to ask for one.
// RFC8062 §5 (MAY / FULL): the anonymous principal with the anonymous realm is supported, with anonymous PKINIT.
// RFC6113 §5.4.1.1 (SHOULD / FULL): a host without a key can use anonymous PKINIT for its armor. It verifies the KDC, so an
// attacker can't be the other end of the armor.
func NewAnonymous(realm string, anchors *x509.CertPool, krb5conf *config.Config, settings ...func(*Settings)) (*Client, error) {
	if anchors == nil {
		return nil, errWithoutAnchors
	}

	cl := &Client{
		Credentials: credentials.NewFromPrincipalName(types.AnonymousPrincipalName(), realmOrDefault(realm, krb5conf)),
		Config:      krb5conf,
		settings:    NewSettings(settings...),
		anonymous:   true,
		sessions: &sessions{
			Entries: make(map[string]*session),
		},
		cache: NewCache(),
	}

	cl.settings.pkinit.Anchors = anchors

	return cl, nil
}

// NewWithCertificate creates a new client that logs in with a certificate and its private key, with PKINIT. A certificate of
// the client comes first, followed by those that lead from it to a trust anchor of the KDC. The private key has to be a
// [crypto.Signer] of RSA or ECDSA, and can be in hardware such as a smart card.
//
// The anchors are the certificate authorities that issue the certificates of the KDCs, and have to be given. Don't use those
// of the system. A certificate of a KDC names the realm in the way of RFC 4556. Those of Active Directory don't, and need
// PKINITHosts. Revocation is only checked with VerifyPKINITCertificate.
//
// Set the realm to empty string to use the default realm from config.
//
// RFC4556 §3.2.1 (SHOULD / FULL): all certificates that are given here are sent, except for a root.
// RFC4556 §3.3 (MUST / FULL): the certificates for a path to that of the client can be given here.
// ASVS v5.0.0-6.3.3 (L2 / PARTIAL): with a key in hardware that needs a PIN, the login has two factors. Whether it does is
// up to the application.
// ASVS v5.0.0-6.7.1 (L3 / SCOPE): the application keeps the trust anchors, and has to protect them against changes.
func NewWithCertificate(username, realm string, certificate tls.Certificate, anchors *x509.CertPool, krb5conf *config.Config, settings ...func(*Settings)) (*Client, error) {
	key, ok := certificate.PrivateKey.(stdcrypto.Signer)
	if !ok {
		return nil, fmt.Errorf("the private key of type %T can't sign", certificate.PrivateKey)
	}

	if len(certificate.Certificate) == 0 {
		return nil, errors.New("there is no certificate")
	}

	if anchors == nil {
		return nil, errWithoutAnchors
	}

	chain := make([]*x509.Certificate, 0, len(certificate.Certificate))

	for _, b := range certificate.Certificate {
		cert, err := x509.ParseCertificate(b)
		if err != nil {
			return nil, fmt.Errorf("error parsing the certificate: %w", err)
		}

		chain = append(chain, cert)
	}

	cl := &Client{
		Credentials: credentials.New(username, realmOrDefault(realm, krb5conf)).WithCertificate(key, chain...),
		Config:      krb5conf,
		settings:    NewSettings(settings...),
		sessions: &sessions{
			Entries: make(map[string]*session),
		},
		cache: NewCache(),
	}

	cl.settings.pkinit.Anchors = anchors

	return cl, nil
}

func realmOrDefault(realm string, krb5conf *config.Config) string {
	if realm == "" && krb5conf != nil {
		return krb5conf.LibDefaults.DefaultRealm
	}

	return realm
}

// NewFromCCache create a client from a populated client cache. That can be one of an anonymous client, such as from kinit -n.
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

	// RFC8062 §4.1 (MUST / FULL): the name and realm of an anonymous client in the cache are used for later requests, which
	// go to the realm that issued its ticket granting ticket.
	if p := c.DefaultPrincipal; p.Realm == types.AnonymousRealm && p.PrincipalName.IsAnonymous() {
		cl.cacheRealm = issuingRealm(c)
	}

	home := cl.homeRealm()
	spn := types.PrincipalName{
		NameType:   nametype.KRB_NT_SRV_INST,
		NameString: []string{tgsName, home},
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
	cl.sessions.Entries[home] = &session{
		realm:      home,
		authTime:   cred.AuthTime,
		startTime:  cred.StartTime,
		endTime:    cred.EndTime,
		renewTill:  cred.RenewTill,
		tgt:        tgt,
		sessionKey: cred.Key,
		flags:      cred.TicketFlags,
		addresses:  types.HostAddresses(cred.Addresses),

		okAsDelegate: true,
	}

	issued := make(map[string][]crossRealmTicket)

	for _, cred := range c.GetEntries() {
		var tkt messages.Ticket

		err = tkt.Unmarshal(cred.Ticket)
		if err != nil {
			return cl, fmt.Errorf("cache entry ticket bytes are not valid: %w", err)
		}

		if n := tkt.SName.NameString; len(n) == 2 && n[0] == tgsName && n[1] != tkt.Realm {
			issued[n[1]] = append(issued[n[1]], crossRealmTicket{
				issuer:       tkt.Realm,
				okAsDelegate: types.IsFlagSet(&cred.TicketFlags, flags.OKAsDelegate),
			})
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
			false,
		)
	}

	allowed := map[string]bool{home: true}

	for spn, e := range cl.cache.Entries {
		e.okAsDelegatePath = okAsDelegatePath(issued, allowed, e.Ticket.Realm)
		cl.cache.Entries[spn] = e
	}

	return cl, nil
}

// Returns the realm of the first ticket granting ticket that is for the realm which issued it, or an empty string.
func issuingRealm(c *credentials.CCache) string {
	for _, cred := range c.GetEntries() {
		if n := cred.Server.PrincipalName.NameString; len(n) == 2 && n[0] == tgsName && n[1] == cred.Server.Realm {
			return n[1]
		}
	}

	return ""
}

type crossRealmTicket struct {
	issuer       string
	okAsDelegate bool
}

func okAsDelegatePath(issued map[string][]crossRealmTicket, allowed map[string]bool, realm string) bool {
	if ok, found := allowed[realm]; found {
		return ok
	}

	// This is also the answer for a path that comes back to the realm.
	allowed[realm] = false

	// A cache doesn't record how a ticket was obtained, so every path to its realm has to allow delegation.
	for _, x := range issued[realm] {
		if !x.okAsDelegate || !okAsDelegatePath(issued, allowed, x.issuer) {
			return false
		}
	}

	allowed[realm] = len(issued[realm]) > 0

	return allowed[realm]
}

// Key returns the client's encryption key for the specified encryption type and its kvno (kvno of zero will find latest).
// The key can be retrieved either from the keytab or generated from the client's password.
// If the client has both a keytab and a password defined the keytab is favored as the source for the key
// A KRBError can be passed in the event the KDC returns one of type KDC_ERR_PREAUTH_REQUIRED or KDC_ERR_PREAUTH_FAILED
// and is required to derive the key for pre-authentication from the client's password. If a KRBError is not
// available, pass nil to this argument. The error's salt and string-to-key parameters are used for that call only.
// Without an error, the parameters that decrypted the last verified AS_REP are used, since a KDC only sends them when
// it asks for pre-authentication, and an unauthenticated KRBError must not decide the key of a later request.
//
// ASVS v5.0.0-9.1.1 (L1 / FULL): the parameters for later logins come from a reply that was verified, not from an
// unauthenticated error.
func (cl *Client) Key(etype etype.EType, kvno int, krberr *messages.KRBError) (types.EncryptionKey, int, error) {
	if cl.Credentials.HasKeytab() && etype != nil {
		return cl.Credentials.Keytab().GetEncryptionKey(cl.Credentials.CName(), cl.Credentials.Domain(), kvno, etype.GetETypeID())
	} else if cl.Credentials.HasPassword() {
		cname, realm := cl.Credentials.CName(), cl.Credentials.Domain()

		pas, err := cl.keyPAData(krberr)
		if err != nil {
			return types.EncryptionKey{}, 0, err
		}

		// RFC 4120 Section 3.1: "the contents of the KRB_ERROR message are not integrity-protected", so the
		// principal and realm the error names are the attacker's choice wherever it can be substituted. Only
		// the explicit salt in the pre-authentication data is taken from it; the default salt comes from the
		// identity this client is authenticating as, so an attacker cannot pick the salt the password is
		// stretched with.
		//
		// RFC4120 §1.7 (MAY / FULL): the secret key of a user is derived from the password.
		// MS-KILE §3.1.1.2 (MUST / FULL): for AES the password is used as the UTF-8 octets of the string.
		key, _, err := crypto.GetKeyFromPassword(cl.Credentials.Password(), cname, realm, etype.GetETypeID(),
			paDataForEType(pas, etype.GetETypeID()))

		return key, 0, err
	}

	return types.EncryptionKey{}, 0, errors.New("credential has neither keytab or password to generate key")
}

func (cl *Client) keyPAData(krberr *messages.KRBError) (types.PADataSequence, error) {
	if krberr == nil || len(krberr.EData) == 0 ||
		(krberr.ErrorCode != errorcode.KDC_ERR_PREAUTH_REQUIRED && krberr.ErrorCode != errorcode.KDC_ERR_PREAUTH_FAILED &&
			krberr.ErrorCode != errorcode.KDC_ERR_MORE_PREAUTH_DATA_REQUIRED) {
		return cl.settings.preAuthPAData.load(cl.Credentials.CName(), cl.Credentials.Domain()), nil
	}

	var pas types.PADataSequence

	if err := pas.Unmarshal(krberr.EData); err != nil {
		return nil, fmt.Errorf("could not get PAData from KRBError to generate key from password: %w", err)
	}

	// RFC 4120 Section 5.2.7.3: "clients SHOULD ignore a PA-PW-SALT accompanying a KRB-ERROR message that
	// requests additional pre-authentication". https://www.rfc-editor.org/rfc/rfc4120#section-5.2.7.3
	//
	// ASVS v5.0.0-2.2.1 (L1 / FULL): a PA-PW-SALT is removed, as nothing authenticates it.
	// RFC4120 §5.2.7.3 (SHOULD / FULL): the salt that comes with a request for pre-authentication is ignored.
	return slices.DeleteFunc(pas, func(pa types.PAData) bool { return pa.PADataType == patype.PA_PW_SALT }), nil
}

// ASVS v5.0.0-9.1.2 (L1 / FULL): parameters for another encryption type than the chosen one are left out, so they can't
// switch the key to it.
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
		// RFC4120 §1.5.1 (SHOULD / FULL): pre-authentication data of an unknown type is kept as it is and otherwise
		// ignored.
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
	// Client needs to have either a password, keytab, certificate or a session already (later when loading from CCache).
	if !cl.hasCredentials() {
		authTime, _, err := cl.sessionTimes(cl.loginRealm())
		if err != nil || authTime.IsZero() {
			return false, errors.New("client has neither a keytab, a password nor a certificate set and no session")
		}
	}

	if !cl.Config.LibDefaults.DNSLookupKDC {
		for _, r := range cl.Config.Realms {
			if r.Realm == cl.loginRealm() {
				if len(r.KDC) > 0 {
					return true, nil
				}

				return false, errors.New("client krb5 config does not have any defined KDCs for the default realm")
			}
		}
	}

	return true, nil
}

func (cl *Client) hasCredentials() bool {
	return cl.Credentials.HasPassword() || cl.Credentials.HasKeytab() || cl.usesPKINIT()
}

func (cl *Client) usesPKINIT() bool { return cl.anonymous || cl.Credentials.HasCertificate() }

// Login the client with the KDC via an AS exchange.
func (cl *Client) Login() error {
	if ok, err := cl.IsConfigured(); !ok {
		return err
	}

	if !cl.hasCredentials() {
		_, endTime, err := cl.sessionTimes(cl.loginRealm())
		if err != nil {
			return krberror.Errorf(err, krberror.KRBMsgError, "no user credentials available and error getting any existing session")
		}

		// ASVS v5.0.0-7.3.2 (L2 / FULL): without a password, keytab or certificate, there is no new login once the
		// ticket granting ticket has expired.
		// ASVS v5.0.0-9.2.1 (L1 / FULL): a ticket granting ticket that has expired isn't used.
		if time.Now().UTC().After(endTime) {
			return krberror.New(krberror.KRBMsgError, "cannot login, no user credentials available and no valid existing session")
		}
		// no credentials but there is a session with tgt already.
		return nil
	}

	epoch := cl.sessions.current()

	ASReq, err := messages.NewASReqForTGT(cl.Credentials.Domain(), cl.Config, cl.Credentials.CName())
	if err != nil {
		return krberror.Errorf(err, krberror.KRBMsgError, "error generating new AS_REQ")
	}

	ASRep, err := cl.ASExchange(cl.Credentials.Domain(), ASReq, 0)
	if cl.sessions.current() != epoch {
		return ErrDestroyed
	}

	if err != nil {
		return err
	}

	cl.setPrincipal(ASRep)

	// The ticket granting service can be named by the realm that was asked for, where the client's realm has another name.
	return cl.addHomeSession(cl.homeRealm(), ASRep.Ticket, ASRep.DecryptedEncPart, epoch)
}

// AffirmLogin will only perform an AS exchange with the KDC if the client does not already have a TGT.
func (cl *Client) AffirmLogin() (err error) {
	_, endTime, err := cl.sessionTimes(cl.homeRealm())
	if err != nil || time.Now().UTC().After(endTime) {
		if err = cl.Login(); err != nil {
			return fmt.Errorf("could not get valid TGT for client's realm: %w", err)
		}
	}

	return nil
}

func (cl *Client) realmLogin(realm string) (err error) {
	if realm == cl.homeRealm() {
		if err = cl.Login(); err != nil {
			return err
		}
	} else if err = cl.AffirmLogin(); err != nil {
		return err
	}

	// The KDC may have referred the client to another realm when it logged in.
	home := cl.homeRealm()
	if realm == home {
		return nil
	}

	tgt, skey, o, err := cl.sessionTGTPath(home)
	if err != nil {
		return err
	}

	spn := types.PrincipalName{
		NameType:   nametype.KRB_NT_SRV_INST,
		NameString: []string{tgsName, realm},
	}

	// RFC4120 §1.2 (INFO / FULL): a ticket for the ticket granting service of another realm is requested from the KDC
	// of the realm of the client.
	_, tgsRep, o, err := cl.requestTicket(spn, home, tgt, skey, false, o)
	if err != nil {
		return err
	}

	return cl.addSession(tgsRep.Ticket, tgsRep.DecryptedEncPart, o)
}

// Destroy stops the auto-renewal of all sessions and removes the sessions and cache entries from the client. A login or
// a request that is in progress adds none after it, and the login returns ErrDestroyed.
//
// ASVS v5.0.0-7.4.1 (L1 / PARTIAL): the renewal stops and the tickets are removed from the client, but those that were
// issued stay valid until they expire, since Kerberos has no revocation.
// ASVS v5.0.0-14.2.7 (L3 / PARTIAL): the keys and the password are released to the garbage collector, but not
// overwritten.
//
// RFC7235 §6.2 (INFO / FULL): the user can discard the tickets that are kept for later requests.
//
// RFC2743 §2.1.2 (INFO / FULL): the tickets, their keys, and the password or keytab are dropped.
func (cl *Client) Destroy() {
	// The credentials go first, so that a renewal which finds its session ended can't log in again.
	//
	// ASVS v5.0.0-15.4.1 (L3 / NONE): this field is replaced without a lock, while other goroutines such as those that
	// renew sessions can read it.
	cl.Credentials = credentials.New("", "")
	cl.sessions.end(cl.cache)
	cl.Log("client destroyed")
}

// Diagnostics runs a set of checks that the client is properly configured and writes details to the [io.Writer] provided.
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
			if !slices.Contains(loginRealmEncTypes, et) {
				errs = append(errs, fmt.Sprintf("default_tkt_enctypes specifies %d but this enctype is not available in the client's keytab", et))
			}
		}

		for _, et := range cl.Config.LibDefaults.PreferredPreauthTypes {
			if !slices.ContainsFunc(loginRealmEncTypes, func(val int32) bool { return int(val) == et }) {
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

// Print writes the details of the client to the [io.Writer] provided.
//
// ASVS v5.0.0-14.2.6 (L3 / FULL): passwords, keys and tickets are left out of the diagnostics.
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
