// SPDX-FileCopyrightText: 2019 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-krb5/krb5/internal/pkinit"
	"github.com/go-krb5/krb5/types"
)

// Settings holds optional client settings.
type Settings struct {
	disablePAFXFast         bool
	assumePreAuthentication atomic.Bool
	preAuthEType            atomic.Int32
	preAuthPAData           keptPAData
	preAuthSPAKE            atomic.Bool
	logger                  *log.Logger
	dialer                  Dialer
	armor                   *Client
	nonconformingFAST       bool
	pkinit                  pkinit.Policy
	pkinitGroups            []PKINITGroup
}

type keptPAData struct {
	// ASVS v5.0.0-15.4.1 (L3 / FULL): the parameters are only accessed while holding this lock.
	mu    sync.Mutex
	cname types.PrincipalName
	realm string
	pas   types.PADataSequence
}

func (k *keptPAData) store(cname types.PrincipalName, realm string, pas types.PADataSequence) {
	k.mu.Lock()
	defer k.mu.Unlock()

	cname.NameString = slices.Clone(cname.NameString)

	pas = slices.Clone(pas)
	for i := range pas {
		pas[i].PADataValue = slices.Clone(pas[i].PADataValue)
	}

	k.cname, k.realm, k.pas = cname, realm, pas
}

func (k *keptPAData) load(cname types.PrincipalName, realm string) types.PADataSequence {
	k.mu.Lock()
	defer k.mu.Unlock()

	if !k.cname.Equal(cname) || k.realm != realm {
		return nil
	}

	return k.pas
}

// A Dialer is a means to establish a connection.
//
// RFC6251 §5 (MUST / NONE): a Dialer that uses TLS has to validate the certificate of the KDC. It only gets the address
// of the KDC and not the realm, which it would have to compare to the id-krb5starttls-san name.
// RFC6251 §5 (MAY / PARTIAL): a Dialer can compare the certificate to one that it is configured with. The library has
// nothing for this.
type Dialer interface {
	Dial(network, addr string) (c net.Conn, err error)
}

type jsonSettings struct {
	DisablePAFXFast         bool
	AssumePreAuthentication bool
	FASTArmor               bool
}

// NewSettings creates a new client settings struct.
func NewSettings(settings ...func(*Settings)) *Settings {
	s := &Settings{
		// ASVS v5.0.0-12.3.1 (L2 / PARTIAL): messages are sent over plain TCP and UDP. Kerberos encrypts the secrets in
		// them, but not the names of the client and the service. UseDialer can supply an encrypted transport.
		dialer: &net.Dialer{
			// ASVS v5.0.0-13.2.6 (L3 / FULL): connecting to a KDC has a timeout.
			Timeout: time.Second * 5,
		},
	}

	for _, set := range settings {
		set(s)
	}

	return s
}

// DisablePAFXFAST used to configure the client to not send an empty PA-REQ-ENC-PA-REP, with which a KDC shows that the
// request wasn't changed on the way. Despite its name it has nothing to do with FAST, which FASTArmor is for.
//
// s := NewSettings(DisablePAFXFAST(true)).
func DisablePAFXFAST(b bool) func(*Settings) {
	return func(s *Settings) {
		s.disablePAFXFast = b
	}
}

// FASTArmor has the client protect its logins and its requests for service tickets with FAST (RFC 6113 Section 5.4), and
// refuse the answers of a KDC that aren't. Nobody who records a login can then guess the password offline, and the errors
// of the KDC can't be forged. Only the KDC of another realm than that of the client can issue service tickets without it.
//
// The ticket of the host is the armor. It is usually a client with the keytab of the machine, which logs in when it has
// to and can be shared by any number of clients:
//
//	host := client.NewWithKeytab("host/web.example.com", "EXAMPLE.COM", kt, cfg)
//	cl := client.NewWithPassword("user", "EXAMPLE.COM", password, cfg, client.FASTArmor(host))
//
// A host without a key can be a client from NewAnonymous.
//
// The host can be from another realm, if there is a path from it to that of the client. Every login fails with
// messages.ErrNoFAST if the KDC doesn't support FAST. In Active Directory it has to be enabled with the policy "KDC support
// for claims, compound authentication and Kerberos armoring".
//
// RFC6113 §1.2 (MUST / FULL): with this setting the client has FAST with FX_FAST_ARMOR_AP_REQUEST and the encrypted
// challenge. It always has the padata of section 5.2.
func FASTArmor(host *Client) func(*Settings) {
	return func(s *Settings) {
		s.armor = host
	}
}

// AcceptNonconformingFAST accepts the replies of Heimdal 7 with FASTArmor. It doesn't strengthen the key of its reply, as
// RFC 6113 Section 5.4.6 requires, and derives the key of its encrypted challenge in another way. Without this setting the
// login fails with messages.ErrUnstrengthenedKey. It has no FAST for service tickets either, so requests for these aren't
// protected with this setting.
//
// WARNING: whoever records the reply to a login can guess the password offline, as without FAST. The errors of a login are
// still protected, and the password is still not exposed to a server that only pretends to be the KDC.
func AcceptNonconformingFAST(b bool) func(*Settings) {
	return func(s *Settings) {
		s.nonconformingFAST = b
	}
}

// PKINITGroup is a group for the key exchange of PKINIT.
type PKINITGroup = pkinit.Group

// The groups for PKINITGroups. PKINITGroupMODP1024 is too weak, and only for a KDC that has no other.
const (
	PKINITGroupMODP1024 = pkinit.MODP1024
	PKINITGroupMODP2048 = pkinit.MODP2048
	PKINITGroupMODP4096 = pkinit.MODP4096
	PKINITGroupP256     = pkinit.P256
	PKINITGroupP384     = pkinit.P384
	PKINITGroupP521     = pkinit.P521
)

// PKINITGroups sets the groups for the key exchange of a client from NewWithCertificate or NewAnonymous. The first one
// is used, and the others only when the KDC refuses it and asks for them. By default these are PKINITGroupMODP2048,
// which most KDCs have, PKINITGroupP256, PKINITGroupP384, PKINITGroupP521 and PKINITGroupMODP4096.
func PKINITGroups(groups ...PKINITGroup) func(*Settings) {
	return func(s *Settings) {
		s.pkinitGroups = groups
	}
}

// PKINITHosts sets the DNS names of the KDCs, for certificates that don't name the realm in the way of RFC 4556, such as
// those of Active Directory. A certificate with one of these names is accepted when it is for a KDC, which is the purpose
// "KDC Authentication" in Windows. The name can be that of the domain, which the template "Kerberos Authentication" includes.
func PKINITHosts(names ...string) func(*Settings) {
	return func(s *Settings) {
		s.pkinit.Hosts = names
	}
}

// AcceptPKINITWithSHA1 accepts a signature with SHA-1 from a KDC that has nothing better. Certificates that are signed with
// SHA-1 are always refused.
//
// WARNING: whoever can have the KDC sign something that collides with another reply can pretend to be the KDC.
func AcceptPKINITWithSHA1(b bool) func(*Settings) {
	return func(s *Settings) {
		s.pkinit.AllowSHA1 = b
	}
}

// RequirePKINITKeyDerivation refuses a KDC without the key derivation functions of RFC 8636. The older one only has SHA-1,
// and doesn't bind the key to the request. Active Directory and Heimdal 7 have no other.
func RequirePKINITKeyDerivation(b bool) func(*Settings) {
	return func(s *Settings) {
		s.pkinit.RequireKDF = b
	}
}

// VerifyPKINITCertificate sets a function that can refuse the certificate of a KDC, such as one that was revoked. The client
// doesn't check for revocation by itself. The function is called at each login, also when the client logs in again by itself,
// after everything else about the certificate and its signature was verified. With an error the login fails with ErrUntrustedKDC, and the error of
// the function is in its chain.
//
// Each of the chains has the certificate of the KDC first and one of the anchors last. There is more than one if several
// paths lead to an anchor, and one that is good is enough. This refuses the certificates on a list that was loaded earlier,
// if it was issued by the same authority:
//
//	client.VerifyPKINITCertificate(func(chains [][]*x509.Certificate) error {
//		serial := chains[0][0].SerialNumber
//		if slices.ContainsFunc(crl.RevokedCertificateEntries, func(e x509.RevocationListEntry) bool {
//			return e.SerialNumber.Cmp(serial) == 0
//		}) {
//			return errors.New("the certificate was revoked")
//		}
//
//		return nil
//	})
//
// The function has to verify the signature of a list with [x509.RevocationList.CheckSignatureFrom] and that it isn't out of
// date, and decides what happens when the status isn't known. The login waits for it, so give a lookup a timeout. It can be
// called from several goroutines at once, and must not use the client or change the certificates.
func VerifyPKINITCertificate(verify func(chains [][]*x509.Certificate) error) func(*Settings) {
	return func(s *Settings) {
		s.pkinit.VerifyCertificate = verify
	}
}

// UseDialer sets the dialer which connects to the KDCs.
//
// RFC6251 §2 (MUST / PARTIAL): the client never asks for STARTTLS itself. A Dialer can negotiate it and return the TLS
// connection.
// RFC6251 §8 (SHOULD / PARTIAL): there is no setting that requires STARTTLS, for a realm or for all. A Dialer can, when
// it refuses UDP and fails without TLS.
func UseDialer(dialer Dialer) func(*Settings) {
	return func(s *Settings) {
		s.dialer = dialer
	}
}

// DisablePAFXFAST indicates if the client should not send an empty PA-REQ-ENC-PA-REP.
func (s *Settings) DisablePAFXFAST() bool {
	return s.disablePAFXFast
}

// AssumePreAuthentication used to configure the client to assume pre-authentication is required. Its first login then
// starts with an encrypted timestamp, before the KDC can offer SPAKE, unless the setting disable_encrypted_timestamp of
// the realm rules that out. Without this option the client assumes it after the KDC has asked for it, and then starts
// with SPAKE if the KDC has offered that.
//
// s := NewSettings(AssumePreAuthentication(true)).
func AssumePreAuthentication(b bool) func(*Settings) {
	return func(s *Settings) {
		s.assumePreAuthentication.Store(b)
	}
}

// AssumePreAuthentication indicates if the client should proactively assume using pre-authentication.
func (s *Settings) AssumePreAuthentication() bool {
	return s.assumePreAuthentication.Load()
}

// Logger used to configure client with a logger.
//
// s := NewSettings(kt, Logger(l)).
func Logger(l *log.Logger) func(*Settings) {
	return func(s *Settings) {
		// ASVS v5.0.0-16.3.1 (L2 / PARTIAL): nothing is logged without this option, and with it a failed login is still
		// only returned as an error.
		// ASVS v5.0.0-16.3.4 (L2 / PARTIAL): with this option failed renewals are logged, but other errors are only
		// returned.
		s.logger = l
	}
}

// Logger returns the client logger instance.
func (s *Settings) Logger() *log.Logger {
	return s.logger
}

// Log will write to the service's logger if it is configured.
func (cl *Client) Log(format string, v ...any) {
	if cl.settings.Logger() != nil {
		// ASVS v5.0.0-16.2.1 (L2 / PARTIAL): most entries say which ticket or realm they are about, but the time
		// depends on the flags of the logger.
		// ASVS v5.0.0-16.2.4 (L2 / NONE): the entries are free text rather than of a common format.
		// ASVS v5.0.0-16.4.1 (L2 / NONE): realms and errors from the KDC are written as they are, including line
		// breaks.
		_ = cl.settings.Logger().Output(2, fmt.Sprintf(format, v...))
	}
}

// JSON returns a JSON representation of the settings.
func (s *Settings) JSON() (string, error) {
	js := jsonSettings{
		DisablePAFXFast:         s.disablePAFXFast,
		AssumePreAuthentication: s.assumePreAuthentication.Load(),
		FASTArmor:               s.armor != nil,
	}

	b, err := json.MarshalIndent(js, "", "  ")
	if err != nil {
		return "", err
	}

	return string(b), nil
}
