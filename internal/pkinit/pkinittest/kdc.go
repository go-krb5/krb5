// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package pkinittest is the side of the KDC in PKINIT, for tests. It shares nothing with the client but the CMS and the
// MODP groups.
package pkinittest

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 4556 has no other hash.
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	krbcrypto "github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/internal/cms"
	"github.com/go-krb5/krb5/internal/modp"
	"github.com/go-krb5/krb5/types"
)

// The object identifiers.
var (
	OIDAuthData  = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 1}
	OIDDHKeyData = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 2}
	OIDKPKdc     = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 5}
	OIDSHA256    = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	OIDSHA256KDF = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 6, 2}
	OIDGroup     = asn1.ObjectIdentifier{1, 2, 840, 10046, 2, 1}
	OIDCurve     = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	OIDP256      = asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
)

// Authority is a certificate authority.
type Authority struct {
	Certificate *x509.Certificate

	key crypto.Signer
}

// NewAuthority returns a certificate authority, which a parent has certified unless it is nil.
func NewAuthority(t *testing.T, name string, parent *Authority) *Authority {
	t.Helper()

	a := &Authority{}
	a.Certificate, a.key = parent.issue(t, &x509.Certificate{
		Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SubjectKeyId: []byte(name),
	})

	return a
}

// Pool returns a pool with the authority.
func (a *Authority) Pool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(a.Certificate)

	return pool
}

// Issue returns a certificate and its key.
func (a *Authority) Issue(t *testing.T, template *x509.Certificate) *cms.Signer {
	t.Helper()

	cert, key := a.issue(t, template)

	return &cms.Signer{Key: key, Certificates: []*x509.Certificate{cert}}
}

// KDC returns the certificate of the KDC of the realm.
func (a *Authority) KDC(t *testing.T, realm string) *cms.Signer {
	t.Helper()

	return a.Issue(t, &x509.Certificate{KeyUsage: x509.KeyUsageDigitalSignature, ExtraExtensions: []pkix.Extension{PrincipalName(t, realm, "krbtgt", realm)}})
}

// Client returns the certificate of a user.
func (a *Authority) Client(t *testing.T, name string) tls.Certificate {
	t.Helper()

	s := a.Issue(t, &x509.Certificate{Subject: pkix.Name{CommonName: name}, KeyUsage: x509.KeyUsageDigitalSignature})

	return tls.Certificate{Certificate: [][]byte{s.Certificates[0].Raw}, PrivateKey: s.Key}
}

// Revoke returns a list with the certificate as the one that was revoked.
func (a *Authority) Revoke(t *testing.T, cert *x509.Certificate) *x509.RevocationList {
	t.Helper()

	b, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: time.Now(), NextUpdate: time.Now().Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: cert.SerialNumber, RevocationTime: time.Now()}},
	}, a.Certificate, a.key)
	require.NoError(t, err)

	list, err := x509.ParseRevocationList(b)
	require.NoError(t, err)

	return list
}

func (a *Authority) issue(t *testing.T, template *x509.Certificate) (*x509.Certificate, crypto.Signer) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template.SerialNumber, err = rand.Int(rand.Reader, big.NewInt(1<<62))
	require.NoError(t, err)

	if template.NotAfter.IsZero() {
		template.NotAfter = time.Now().Add(time.Hour)
	}

	template.NotBefore = template.NotAfter.Add(-2 * time.Hour)

	parent, signer := template, crypto.Signer(key)
	if a != nil {
		parent, signer = a.Certificate, a.key
	}

	b, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), signer)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(b)
	require.NoError(t, err)

	return cert, key
}

// PrincipalName returns the critical extension with an id-pkinit-san.
func PrincipalName(t *testing.T, realm string, components ...string) pkix.Extension {
	t.Helper()

	name := marshal(t, asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 2})
	name = append(name, tagged(0, principal(t, realm, components...))...)

	return pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Critical: true, Value: sequence(tagged(0, name))}
}

// Request is what the KDC has read from a PA-PK-AS-REQ.
type Request struct {
	Signed   *cms.SignedData
	AuthPack AuthPack
}

// AuthPack is that of RFC 4556, as a KDC reads it.
type AuthPack struct {
	PKAuthenticator struct {
		Cusec          int       `asn1:"explicit,tag:0"`
		CTime          time.Time `asn1:"generalized,explicit,tag:1"`
		Nonce          int64     `asn1:"explicit,tag:2"`
		PAChecksum     []byte    `asn1:"explicit,tag:3"`
		FreshnessToken []byte    `asn1:"explicit,optional,tag:4"`
		PAChecksum2    struct {
			Checksum  []byte                   `asn1:"explicit,tag:0"`
			Algorithm pkix.AlgorithmIdentifier `asn1:"explicit,tag:1"`
		} `asn1:"explicit,optional,tag:5"`
	} `asn1:"explicit,tag:0"`
	ClientPublicValue struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	} `asn1:"explicit,tag:1"`
	SupportedCMSTypes []pkix.AlgorithmIdentifier `asn1:"explicit,tag:2"`
	SupportedKDFs     []struct {
		ID asn1.ObjectIdentifier `asn1:"explicit,tag:0"`
	} `asn1:"explicit,tag:4"`
}

// Open reads a PA-PK-AS-REQ, and verifies that it is for the KDC-REQ-BODY.
func Open(t *testing.T, value, body []byte) *Request {
	t.Helper()

	var (
		req struct {
			SignedAuthPack []byte `asn1:"tag:0"`
		}
		r Request
	)

	unmarshal(t, value, &req)

	signed, err := cms.Parse(req.SignedAuthPack)
	require.NoError(t, err)
	require.Equal(t, OIDAuthData, signed.ContentType)

	r.Signed = signed
	unmarshal(t, signed.Content, &r.AuthPack)

	sum := sha1.Sum(body) //nolint:gosec // RFC 4556 has no other hash.
	require.Equal(t, sum[:], r.AuthPack.PKAuthenticator.PAChecksum)

	// MS-PKCA Section 2.2.3.
	if checksum2 := r.AuthPack.PKAuthenticator.PAChecksum2; len(checksum2.Checksum) > 0 {
		sum2 := sha256.Sum256(body)
		require.Equal(t, sum2[:], checksum2.Checksum)
		require.Equal(t, OIDSHA256, checksum2.Algorithm.Algorithm)
		require.Empty(t, checksum2.Algorithm.Parameters.FullBytes)
	}

	require.WithinDuration(t, time.Now(), r.AuthPack.PKAuthenticator.CTime, 5*time.Second)

	return &r
}

// Reply is what the KDC answers. Change it before Seal to have it do something wrong.
type Reply struct {
	Signer        *cms.Signer
	ContentType   asn1.ObjectIdentifier
	Nonce         int64
	PublicKey     []byte
	ServerDHNonce []byte
	Expiration    time.Time
	KDF           asn1.ObjectIdentifier

	secret []byte
}

// Answer agrees on a key with P-256 or the MODP group with 2048 bits, whichever the client has chosen.
func (r *Request) Answer(t *testing.T, signer *cms.Signer) *Reply {
	t.Helper()

	rep := &Reply{Signer: signer, ContentType: OIDDHKeyData, Nonce: r.AuthPack.PKAuthenticator.Nonce, KDF: OIDSHA256KDF}
	public := r.AuthPack.ClientPublicValue

	if public.Algorithm.Algorithm.Equal(OIDCurve) {
		var curve asn1.ObjectIdentifier

		unmarshal(t, public.Algorithm.Parameters.FullBytes, &curve)
		require.Equal(t, OIDP256, curve)

		key, err := ecdh.P256().GenerateKey(rand.Reader)
		require.NoError(t, err)

		peer, err := ecdh.P256().NewPublicKey(public.PublicKey.Bytes)
		require.NoError(t, err)

		rep.secret, err = key.ECDH(peer)
		require.NoError(t, err)

		rep.PublicKey = key.PublicKey().Bytes()

		return rep
	}

	require.Equal(t, OIDGroup, public.Algorithm.Algorithm)

	var (
		params struct{ P, G, Q *big.Int }
		y      *big.Int
	)

	unmarshal(t, public.Algorithm.Parameters.FullBytes, &params)
	require.Equal(t, modp.Group14().Prime(), params.P.Bytes())
	require.Equal(t, int64(2), params.G.Int64())
	require.Equal(t, params.P, new(big.Int).Add(new(big.Int).Lsh(params.Q, 1), big.NewInt(1)))
	unmarshal(t, public.PublicKey.Bytes, &y)

	key, err := modp.Group14().GenerateKey()
	require.NoError(t, err)

	rep.secret, err = key.SharedSecret(y.Bytes())
	require.NoError(t, err)

	rep.PublicKey = marshal(t, new(big.Int).SetBytes(key.PublicKey()))

	return rep
}

// Exchange is what the key is bound to.
type Exchange struct {
	Realm        string
	CRealm       string // That of the client, if it is another.
	CName, SName []string
	ASReq        []byte
	EType        int32
}

// Seal returns the PA-PK-AS-REP and the reply key.
func (r *Reply) Seal(t *testing.T, e Exchange) (value []byte, key types.EncryptionKey) {
	t.Helper()

	info := tagged(0, marshal(t, asn1.BitString{Bytes: r.PublicKey, BitLength: 8 * len(r.PublicKey)}))
	info = append(info, tagged(1, marshal(t, r.Nonce))...)

	if !r.Expiration.IsZero() {
		b, err := asn1.MarshalWithParams(r.Expiration.UTC().Truncate(time.Second), "generalized")
		require.NoError(t, err)

		info = append(info, tagged(2, b)...)
	}

	signed, err := cms.Sign(r.ContentType, sequence(info), r.Signer)
	require.NoError(t, err)

	rep := marshal(t, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: signed})
	if r.ServerDHNonce != nil {
		rep = append(rep, tagged(1, marshal(t, r.ServerDHNonce))...)
	}

	if r.KDF != nil {
		rep = append(rep, tagged(2, sequence(tagged(0, marshal(t, r.KDF))))...)
	}

	value = tagged(0, sequence(rep))

	et, err := krbcrypto.GetEType(e.EType)
	require.NoError(t, err)

	var seed []byte

	for n := byte(0); len(seed) < et.GetKeyByteSize(); n++ {
		if r.KDF == nil {
			sum := sha1.Sum(append([]byte{n}, r.secret...)) //nolint:gosec // RFC 4556 has no other hash.
			seed = append(seed, sum[:]...)

			continue
		}

		sum := sha256.Sum256(bytes.Join([][]byte{{0, 0, 0, n + 1}, r.secret, e.otherInfo(t, value)}, nil))
		seed = append(seed, sum[:]...)
	}

	return value, types.EncryptionKey{KeyType: e.EType, KeyValue: et.RandomToKey(seed[:et.GetKeySeedBitLength()/8])}
}

func (e Exchange) otherInfo(t *testing.T, value []byte) []byte {
	t.Helper()

	crealm := e.CRealm
	if crealm == "" {
		crealm = e.Realm
	}

	public := sequence(tagged(0, marshal(t, e.EType)), tagged(1, marshal(t, e.ASReq)), tagged(2, marshal(t, value)))

	return sequence(
		sequence(marshal(t, OIDSHA256KDF)),
		tagged(0, marshal(t, principal(t, crealm, e.CName...))),
		tagged(1, marshal(t, principal(t, e.Realm, e.SName...))),
		tagged(2, marshal(t, public)),
	)
}

// A name has the type NT-SRV-INST if it has more than one component, and NT-PRINCIPAL otherwise. Well-known ones have their
// own.
func principal(t *testing.T, realm string, components ...string) []byte {
	t.Helper()

	nameType := 1
	if len(components) > 1 {
		nameType = 2
	}

	if components[0] == "WELLKNOWN" {
		nameType = 11
	}

	names := make([][]byte, len(components))
	for i, c := range components {
		names[i] = general(c)
	}

	return sequence(tagged(0, general(realm)), tagged(1, sequence(tagged(0, marshal(t, nameType)), tagged(1, sequence(names...)))))
}

func general(s string) []byte {
	return element(asn1.ClassUniversal, asn1.TagGeneralString, false, []byte(s))
}

func sequence(parts ...[]byte) []byte {
	return element(asn1.ClassUniversal, asn1.TagSequence, true, bytes.Join(parts, nil))
}

func tagged(tag int, b []byte) []byte { return element(asn1.ClassContextSpecific, tag, true, b) }

func element(class, tag int, compound bool, b []byte) []byte {
	out, err := asn1.Marshal(asn1.RawValue{Class: class, Tag: tag, IsCompound: compound, Bytes: b})
	if err != nil {
		panic(err)
	}

	return out
}

func marshal(t *testing.T, v any) []byte {
	t.Helper()

	b, err := asn1.Marshal(v)
	require.NoError(t, err)

	return b
}

func unmarshal(t *testing.T, b []byte, v any) {
	t.Helper()

	rest, err := asn1.Unmarshal(b, v)
	require.NoError(t, err)
	require.Empty(t, rest)
}
