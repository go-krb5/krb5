// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package gssapi

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestTLSServerEndPointHashShouldFollowRFC5929 asserts the hash selection rules of RFC 5929 Section 4.1, including
// the mandatory upgrade of MD5 and SHA-1 to SHA-256.
func TestTLSServerEndPointHashShouldFollowRFC5929(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name string
		alg  x509.SignatureAlgorithm
		size int
	}{
		{"MD5WithRSAUpgradesToSHA256", x509.MD5WithRSA, sha256.Size},
		{"SHA1WithRSAUpgradesToSHA256", x509.SHA1WithRSA, sha256.Size},
		{"ECDSAWithSHA1UpgradesToSHA256", x509.ECDSAWithSHA1, sha256.Size},
		{"DSAWithSHA1UpgradesToSHA256", x509.DSAWithSHA1, sha256.Size},
		{"SHA256WithRSA", x509.SHA256WithRSA, sha256.Size},
		{"SHA256WithRSAPSS", x509.SHA256WithRSAPSS, sha256.Size},
		{"ECDSAWithSHA256", x509.ECDSAWithSHA256, sha256.Size},
		{"SHA384WithRSA", x509.SHA384WithRSA, sha512.Size384},
		{"ECDSAWithSHA384", x509.ECDSAWithSHA384, sha512.Size384},
		{"SHA512WithRSA", x509.SHA512WithRSA, sha512.Size},
		{"ECDSAWithSHA512", x509.ECDSAWithSHA512, sha512.Size},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h, err := tlsServerEndPointHash(tc.alg)
			require.NoError(t, err)
			assert.Equal(t, tc.size, h.Size())
		})
	}
}

// TestTLSServerEndPointHashShouldRejectAlgorithmsWithoutASingleHash asserts the case upstream PR #572 got wrong.
// RFC 5929 Section 4.1 leaves the binding undefined when the signature algorithm uses no single hash function, so
// guessing SHA-256 would produce a binding the peer computes differently and fail authentication silently.
func TestTLSServerEndPointHashShouldRejectAlgorithmsWithoutASingleHash(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name string
		alg  x509.SignatureAlgorithm
	}{
		{"PureEd25519", x509.PureEd25519},
		{"MD2WithRSA", x509.MD2WithRSA},
		{"Unknown", x509.UnknownSignatureAlgorithm},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := tlsServerEndPointHash(tc.alg)
			require.ErrorIs(t, err, ErrChannelBindingUndefined)
		})
	}
}

func TestNewChannelBindingTLSServerEndPointShouldPrefixAndHashTheCertificate(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		have     x509.SignatureAlgorithm
		expected crypto.Hash
	}{
		{name: "SHA256WithRSA", have: x509.SHA256WithRSA, expected: crypto.SHA256},
		{name: "SHA384WithRSA", have: x509.SHA384WithRSA, expected: crypto.SHA384},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cert := testChannelBindingCertificate(t, tc.have)

			cb, err := NewChannelBindingTLSServerEndPoint(cert)
			require.NoError(t, err)

			h := tc.expected.New()
			h.Write(cert.Raw)

			assert.Equal(t, h.Sum([]byte("tls-server-end-point:")), cb.ApplicationData)
			assert.Equal(t, AddressTypeUnspecified, cb.InitiatorAddrType)
			assert.Equal(t, AddressTypeUnspecified, cb.AcceptorAddrType)
			assert.Nil(t, cb.InitiatorAddress)
			assert.Nil(t, cb.AcceptorAddress)
		})
	}
}

func TestNewChannelBindingTLSServerEndPointShouldRejectNilCertificate(t *testing.T) {
	t.Parallel()

	_, err := NewChannelBindingTLSServerEndPoint(nil)
	require.EqualError(t, err, "no certificate provided")
}

func TestChannelBindingTLSConstructorsShouldAgreeAcrossPeers(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name           string
		have           func(state *tls.ConnectionState) (*ChannelBinding, error)
		version        uint16
		expectedPrefix string
		expectedLen    int
	}{
		{name: "ExporterOnTLS13", have: NewChannelBindingTLSExporter, version: tls.VersionTLS13, expectedPrefix: "tls-exporter:", expectedLen: 32},
		{name: "UniqueOnTLS12", have: NewChannelBindingTLSUnique, version: tls.VersionTLS12, expectedPrefix: "tls-unique:", expectedLen: 12},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cs, ss := testChannelBindingTLSStates(t, tc.version)

			c, err := tc.have(&cs)
			require.NoError(t, err)

			s, err := tc.have(&ss)
			require.NoError(t, err)

			assert.Equal(t, c.ApplicationData, s.ApplicationData)
			assert.True(t, bytes.HasPrefix(c.ApplicationData, []byte(tc.expectedPrefix)))
			assert.Len(t, c.ApplicationData, len(tc.expectedPrefix)+tc.expectedLen)
		})
	}
}

// TestNewChannelBindingTLSExporterShouldUseZeroLengthContextPerRFC9266 pins the choice of exporter context. The
// cross-peer agreement tests cannot catch a regression here because both peers run the same code and would agree on
// a wrong value just as happily. RFC 9266 Section 3 specifies a zero-length context, which Go's ExportKeyingMaterial
// treats differently from an absent (nil) one on TLS 1.2; see channelBindingExporterContext. This asserts the
// binding matches the zero-length-context computation and does not match the nil-context one, so the test fails if
// the implementation is ever reverted to nil.
func TestNewChannelBindingTLSExporterShouldUseZeroLengthContextPerRFC9266(t *testing.T) {
	t.Parallel()

	cs, _ := testChannelBindingTLSStates(t, tls.VersionTLS12)

	c, err := NewChannelBindingTLSExporter(&cs)
	require.NoError(t, err)

	expectedZeroLength, err := cs.ExportKeyingMaterial(channelBindingExporterLabel, []byte{}, channelBindingExporterLength)
	require.NoError(t, err)

	nilContext, err := cs.ExportKeyingMaterial(channelBindingExporterLabel, nil, channelBindingExporterLength)
	require.NoError(t, err)

	require.NotEqual(t, nilContext, expectedZeroLength,
		"TLS 1.2 exporter output is expected to differ between a nil and a zero-length context; if this fails, "+
			"Go's ExportKeyingMaterial behaviour changed and the regression guard below no longer proves anything")

	assert.Equal(t, append([]byte("tls-exporter:"), expectedZeroLength...), c.ApplicationData)
	assert.NotEqual(t, append([]byte("tls-exporter:"), nilContext...), c.ApplicationData)
}

func TestNewChannelBindingTLSUniqueShouldRejectTLS13(t *testing.T) {
	t.Parallel()

	cs, _ := testChannelBindingTLSStates(t, tls.VersionTLS13)

	_, err := NewChannelBindingTLSUnique(&cs)
	require.ErrorIs(t, err, ErrChannelBindingUndefined)
}

func TestChannelBindingTLSConstructorsShouldRejectMissingState(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		have     func(state *tls.ConnectionState) (*ChannelBinding, error)
		state    *tls.ConnectionState
		expected string
	}{
		{name: "ExporterWithoutState", have: NewChannelBindingTLSExporter, expected: "no TLS connection state provided"},
		{name: "UniqueWithoutState", have: NewChannelBindingTLSUnique, expected: "no TLS connection state provided"},
		{name: "ServerEndPointWithoutState", have: NewChannelBindingTLSServerEndPointFromState, expected: "no TLS connection state provided"},
		{name: "ServerEndPointWithoutPeerCertificates", have: NewChannelBindingTLSServerEndPointFromState, state: &tls.ConnectionState{}, expected: "TLS connection state contains no peer certificates"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := tc.have(tc.state)
			require.EqualError(t, err, tc.expected)
		})
	}
}

func testChannelBindingCertificate(t *testing.T, alg x509.SignatureAlgorithm) *x509.Certificate {
	t.Helper()

	der, _ := testChannelBindingSelfSignedCertificate(t, alg)

	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	return cert
}

func testChannelBindingSelfSignedCertificate(t *testing.T, alg x509.SignatureAlgorithm) ([]byte, *rsa.PrivateKey) {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(1),
		Subject:            pkix.Name{CommonName: "channel-binding-test"},
		DNSNames:           []string{"localhost"},
		NotBefore:          time.Now().Add(-time.Hour),
		NotAfter:           time.Now().Add(time.Hour),
		SignatureAlgorithm: alg,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)

	return der, key
}

func testChannelBindingTLSStates(t *testing.T, version uint16) (client, server tls.ConnectionState) {
	t.Helper()

	der, key := testChannelBindingSelfSignedCertificate(t, x509.SHA256WithRSA)

	cp, sp := net.Pipe()

	t.Cleanup(func() {
		_ = cp.Close()
		_ = sp.Close()
	})

	serverConn := tls.Server(sp, &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   version,
		MaxVersion:   version,
	})

	clientConn := tls.Client(cp, &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // Self signed fixture certificate in a test.
		MinVersion:         version,
		MaxVersion:         version,
	})

	errCh := make(chan error, 1)

	go func() { errCh <- serverConn.Handshake() }()

	require.NoError(t, clientConn.Handshake())
	require.NoError(t, <-errCh)

	return clientConn.ConnectionState(), serverConn.ConnectionState()
}
