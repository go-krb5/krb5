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

// DisablePAFXFAST used to configure the client to not use PA_FX_FAST.
//
// s := NewSettings(DisablePAFXFAST(true)).
//
// RFC6113 §5.4 (MUST / NONE): there is no FAST. This option only decides whether an empty PA-REQ-ENC-PA-REP is sent.
func DisablePAFXFAST(b bool) func(*Settings) {
	return func(s *Settings) {
		s.disablePAFXFast = b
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

// DisablePAFXFAST indicates is the client should disable the use of PA_FX_FAST.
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
	}

	b, err := json.MarshalIndent(js, "", "  ")
	if err != nil {
		return "", err
	}

	return string(b), nil
}
