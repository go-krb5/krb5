// SPDX-FileCopyrightText: 2019 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-krb5/krb5/types"
)

// Settings holds optional client settings.
type Settings struct {
	disablePAFXFast         bool
	assumePreAuthentication atomic.Bool
	preAuthEType            atomic.Int32
	preAuthPAData           keptPAData
	logger                  *log.Logger
	dialer                  Dialer
	armor                   *Client
	nonconformingFAST       bool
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
// The host can be from another realm, if there is a path from it to that of the client. Every login fails with
// messages.ErrNoFAST if the KDC doesn't support FAST. In Active Directory it has to be enabled with the policy "KDC support
// for claims, compound authentication and Kerberos armoring".
//
// RFC6113 §1.2 (MUST / FULL): with this setting the client has FAST with FX_FAST_ARMOR_AP_REQUEST and the encrypted
// challenge. It always has the padata of section 5.2.
// RFC6113 §5.4.1.1 (SHOULD / PARTIAL): the armor is a ticket from the keys of the host. There is no anonymous PKINIT for
// hosts without one.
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

// AssumePreAuthentication used to configure the client to assume pre-authentication is required.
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
