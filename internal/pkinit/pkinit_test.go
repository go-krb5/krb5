// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package pkinit_test

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/internal/cms"
	"github.com/go-krb5/krb5/internal/modp"
	"github.com/go-krb5/krb5/internal/pkinit"
	"github.com/go-krb5/krb5/internal/pkinit/pkinittest"
	"github.com/go-krb5/krb5/types"
)

const (
	realm = "EXAMPLE.COM"
	nonce = 1234567
)

// RFC 4556 Section 3.2.1, RFC 8636 Section 6, RFC 8070 Section 2.3 and MS-PKCA Section 2.2.3.
func TestRequest(t *testing.T) {
	t.Parallel()

	signer := pkinittest.NewAuthority(t, "ca", nil).KDC(t, realm)

	for _, token := range [][]byte{nil, []byte("token")} {
		_, pa, err := pkinit.NewRequest(signer, pkinit.P256, []byte("body"), nonce, token, token != nil)
		require.NoError(t, err)

		actual := pkinittest.Open(t, pa.PADataValue, []byte("body"))
		assert.Equal(t, token, actual.AuthPack.PKAuthenticator.FreshnessToken)
		assert.Equal(t, token != nil, len(actual.AuthPack.PKAuthenticator.PAChecksum2.Checksum) > 0)
		assert.Equal(t, int64(nonce), actual.AuthPack.PKAuthenticator.Nonce)
		assert.Len(t, actual.AuthPack.SupportedCMSTypes, 6)
		require.Len(t, actual.AuthPack.SupportedKDFs, 3)
		assert.Equal(t, pkinittest.OIDSHA256KDF, actual.AuthPack.SupportedKDFs[0].ID)

		cert, err := actual.Signed.Verify(false)
		require.NoError(t, err)
		assert.Equal(t, signer.Certificates[0], cert)
	}
}

// RFC 4556 Sections 3.2.3.1 and 3.2.4, and RFC 8636 Sections 6 and 7.
func TestReplyKey(t *testing.T) {
	t.Parallel()

	ca := pkinittest.NewAuthority(t, "ca", nil)
	other := pkinittest.NewAuthority(t, "other", nil)

	testCases := []struct {
		name     string
		group    pkinit.Group
		policy   pkinit.Policy
		have     func(r *pkinittest.Reply)
		expected string
		err      error
	}{
		{name: "EllipticCurve", group: pkinit.P256},
		{name: "MODPGroup", group: pkinit.MODP2048},
		{name: "OldKeyDerivation", have: func(r *pkinittest.Reply) { r.KDF = nil }},
		{name: "OldKeyDerivationIsRefused", policy: pkinit.Policy{RequireKDF: true}, have: func(r *pkinittest.Reply) { r.KDF = nil }, err: pkinit.ErrOldKeyDerivation},
		{name: "KeyDerivationIsRequired", policy: pkinit.Policy{RequireKDF: true}},
		{name: "UnknownKeyDerivation", have: func(r *pkinittest.Reply) { r.KDF = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 6, 1} }, expected: "was not offered"},
		{name: "NotSigned", have: func(r *pkinittest.Reply) { r.Signer = nil }, err: cms.ErrUnsigned},
		{name: "OtherAuthority", have: func(r *pkinittest.Reply) { r.Signer = other.KDC(t, realm) }, err: pkinit.ErrUntrustedKDC},
		{name: "OtherContentType", have: func(r *pkinittest.Reply) { r.ContentType = pkinittest.OIDAuthData }, expected: "has the type 1.3.6.1.5.2.3.1"},
		{name: "OtherNonce", have: func(r *pkinittest.Reply) { r.Nonce++ }, expected: "not made for this request"},
		{name: "ReusedKey", have: func(r *pkinittest.Reply) { r.Nonce, r.ServerDHNonce = 0, []byte("nonce") }, expected: "not made for this request"},
		{name: "ServerNonce", have: func(r *pkinittest.Reply) { r.ServerDHNonce = []byte("nonce") }, expected: "not made for this request"},
		{name: "NotExpired", have: func(r *pkinittest.Reply) { r.Expiration = time.Now().Add(time.Hour) }},
		{name: "Expired", have: func(r *pkinittest.Reply) { r.Expiration = time.Now().Add(-time.Hour) }, expected: "has expired"},
		{name: "NotOnTheCurve", have: func(r *pkinittest.Reply) { r.PublicKey[10] ^= 1 }, expected: "public key of the KDC is invalid"},
		{name: "NoPublicKey", have: func(r *pkinittest.Reply) { r.PublicKey = nil }, expected: "public key of the KDC is invalid"},
		{name: "WeakPublicKey", group: pkinit.MODP2048, have: func(r *pkinittest.Reply) { r.PublicKey = []byte{2, 1, 1} }, err: modp.ErrInvalidPublicKey},
		{name: "NegativePublicKey", group: pkinit.MODP2048, have: func(r *pkinittest.Reply) { r.PublicKey = []byte{2, 1, 0x85} }, err: modp.ErrInvalidPublicKey},
		{name: "PublicKeyOfAnotherGroup", group: pkinit.MODP2048, have: func(r *pkinittest.Reply) { r.PublicKey = []byte{4, 1, 1} }, expected: "malformed PKINIT message"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			group := tc.group
			if group == 0 {
				group = pkinit.P256
			}

			r, pa, err := pkinit.NewRequest(ca.KDC(t, realm), group, []byte("body"), nonce, nil, false)
			require.NoError(t, err)

			reply := pkinittest.Open(t, pa.PADataValue, []byte("body")).Answer(t, ca.KDC(t, realm))
			if tc.have != nil {
				tc.have(reply)
			}

			value, expected := reply.Seal(t, exchange())

			policy := tc.policy
			policy.Anchors = ca.Pool()

			actual, err := r.ReplyKey(policy, replyOf(value))

			switch {
			case tc.err != nil:
				assert.ErrorIs(t, err, tc.err)
			case tc.expected != "":
				assert.ErrorContains(t, err, tc.expected)
			default:
				require.NoError(t, err)
				assert.Equal(t, expected, actual)
			}
		})
	}
}

// RFC 8636 Section 6.
func TestTheKeyIsBoundToTheRequest(t *testing.T) {
	t.Parallel()

	ca := pkinittest.NewAuthority(t, "ca", nil)

	r, pa, err := pkinit.NewRequest(ca.KDC(t, realm), pkinit.P256, []byte("body"), nonce, nil, false)
	require.NoError(t, err)

	value, key := pkinittest.Open(t, pa.PADataValue, []byte("body")).Answer(t, ca.KDC(t, realm)).Seal(t, exchange())

	testCases := []struct {
		name string
		have func(r *pkinit.Reply)
	}{
		{name: "OtherRequest", have: func(r *pkinit.Reply) { r.ASReq = []byte("other") }},
		{name: "OtherClient", have: func(r *pkinit.Reply) { r.CName.NameString = []string{"mallory"} }},
		{name: "OtherService", have: func(r *pkinit.Reply) { r.SName.NameString = []string{"krbtgt", "OTHER"} }},
		{name: "OtherEncryptionType", have: func(r *pkinit.Reply) { r.EType = etypeID.AES256_CTS_HMAC_SHA384_192 }},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rep := replyOf(value)
			tc.have(&rep)

			actual, err := r.ReplyKey(pkinit.Policy{Anchors: ca.Pool()}, rep)
			require.NoError(t, err)
			assert.NotEqual(t, key.KeyValue, actual.KeyValue)
		})
	}
}

// RFC 4556 Section 3.2.4.
func TestCertificateOfTheKDC(t *testing.T) {
	t.Parallel()

	ca := pkinittest.NewAuthority(t, "ca", nil)
	sub := pkinittest.NewAuthority(t, "sub", ca)
	signing := x509.KeyUsageDigitalSignature
	kdc := []asn1.ObjectIdentifier{pkinittest.OIDKPKdc}
	hosts := []string{"dc.example.com"}

	named := func(components ...string) []pkix.Extension {
		return []pkix.Extension{pkinittest.PrincipalName(t, realm, components...)}
	}

	testCases := []struct {
		name    string
		have    x509.Certificate
		issuer  *pkinittest.Authority
		with    []*x509.Certificate
		hosts   []string
		nobody  bool
		refused bool
	}{
		{name: "Realm", have: x509.Certificate{KeyUsage: signing, ExtraExtensions: named("krbtgt", realm)}},
		{name: "RealmWithoutKeyUsage", have: x509.Certificate{ExtraExtensions: named("krbtgt", realm)}},
		{name: "RealmOfAnotherKDC", have: x509.Certificate{ExtraExtensions: named("krbtgt", "OTHER.COM")}, refused: true},
		{name: "NameInAnotherRealm", have: x509.Certificate{ExtraExtensions: []pkix.Extension{pkinittest.PrincipalName(t, "OTHER.COM", "krbtgt", realm)}}, refused: true},
		{name: "User", have: x509.Certificate{ExtraExtensions: named("user")}, hosts: hosts, refused: true},
		{name: "OtherKeyUsage", have: x509.Certificate{KeyUsage: x509.KeyUsageKeyEncipherment, ExtraExtensions: named("krbtgt", realm)}, refused: true},
		{name: "Expired", have: x509.Certificate{NotAfter: time.Now().Add(-time.Minute), ExtraExtensions: named("krbtgt", realm)}, refused: true},
		{name: "NotYetValid", have: x509.Certificate{NotAfter: time.Now().Add(3 * time.Hour), ExtraExtensions: named("krbtgt", realm)}, refused: true},
		{name: "Intermediate", have: x509.Certificate{ExtraExtensions: named("krbtgt", realm)}, issuer: sub, with: []*x509.Certificate{sub.Certificate}},
		{name: "MissingIntermediate", have: x509.Certificate{ExtraExtensions: named("krbtgt", realm)}, issuer: sub, refused: true},
		{name: "NoAnchors", have: x509.Certificate{ExtraExtensions: named("krbtgt", realm)}, nobody: true, refused: true},
		{name: "Host", have: x509.Certificate{KeyUsage: signing, UnknownExtKeyUsage: kdc, DNSNames: hosts}, hosts: hosts},
		{name: "HostThatIsNotConfigured", have: x509.Certificate{KeyUsage: signing, UnknownExtKeyUsage: kdc, DNSNames: hosts}, refused: true},
		{name: "OtherHost", have: x509.Certificate{KeyUsage: signing, UnknownExtKeyUsage: kdc, DNSNames: []string{"www.example.com"}}, hosts: hosts, refused: true},
		{name: "HostWithoutThePurpose", have: x509.Certificate{KeyUsage: signing, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: hosts}, hosts: hosts, refused: true},
		{name: "HostWithoutKeyUsage", have: x509.Certificate{UnknownExtKeyUsage: kdc, DNSNames: hosts}, hosts: hosts, refused: true},
		{name: "MalformedName", have: x509.Certificate{ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: malformedName(t)}}}, refused: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			issuer := tc.issuer
			if issuer == nil {
				issuer = ca
			}

			signer := issuer.Issue(t, &tc.have)
			signer.Certificates = append(signer.Certificates, tc.with...)

			r, pa, err := pkinit.NewRequest(signer, pkinit.P256, []byte("body"), nonce, nil, false)
			require.NoError(t, err)

			value, _ := pkinittest.Open(t, pa.PADataValue, []byte("body")).Answer(t, signer).Seal(t, exchange())

			policy := pkinit.Policy{Anchors: ca.Pool(), Hosts: tc.hosts}
			if tc.nobody {
				policy.Anchors = nil
			}

			_, err = r.ReplyKey(policy, replyOf(value))
			if tc.refused {
				assert.ErrorIs(t, err, pkinit.ErrUntrustedKDC)

				return
			}

			assert.NoError(t, err)
		})
	}
}

// RFC 4556 Section 3.2.4.
func TestRevokedCertificateOfTheKDC(t *testing.T) {
	t.Parallel()

	ca := pkinittest.NewAuthority(t, "ca", nil)
	sub := pkinittest.NewAuthority(t, "sub", ca)
	kdc := sub.KDC(t, realm)
	kdc.Certificates = append(kdc.Certificates, sub.Certificate)

	errRevoked := errors.New("revoked")

	testCases := []struct {
		name    string
		revoked *x509.Certificate
		anchors *x509.CertPool
		nonce   int64
		asked   int
		err     error
	}{
		{name: "Valid", revoked: ca.Certificate, asked: 1},
		{name: "Revoked", revoked: kdc.Certificates[0], asked: 1, err: errRevoked},
		{name: "UntrustedIsNotAsked", revoked: kdc.Certificates[0], anchors: x509.NewCertPool(), err: pkinit.ErrUntrustedKDC},
		{name: "OldReplyIsNotAsked", revoked: kdc.Certificates[0], nonce: 1},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			list := sub.Revoke(t, tc.revoked)
			asked := 0

			policy := pkinit.Policy{Anchors: ca.Pool(), VerifyCertificate: func(chains [][]*x509.Certificate) error {
				asked++

				require.Len(t, chains, 1)
				require.Len(t, chains[0], 3)
				assert.Equal(t, kdc.Certificates[0].Raw, chains[0][0].Raw)
				assert.Equal(t, ca.Certificate.Raw, chains[0][2].Raw)
				require.NoError(t, list.CheckSignatureFrom(chains[0][1]))

				if slices.ContainsFunc(list.RevokedCertificateEntries, func(e x509.RevocationListEntry) bool {
					return e.SerialNumber.Cmp(chains[0][0].SerialNumber) == 0
				}) {
					return errRevoked
				}

				return nil
			}}
			if tc.anchors != nil {
				policy.Anchors = tc.anchors
			}

			r, pa, err := pkinit.NewRequest(kdc, pkinit.P256, []byte("body"), nonce, nil, false)
			require.NoError(t, err)

			reply := pkinittest.Open(t, pa.PADataValue, []byte("body")).Answer(t, kdc)
			reply.Nonce += tc.nonce

			value, _ := reply.Seal(t, exchange())

			_, err = r.ReplyKey(policy, replyOf(value))

			assert.Equal(t, tc.asked, asked)

			switch {
			case tc.err != nil:
				assert.ErrorIs(t, err, tc.err)
				assert.ErrorIs(t, err, pkinit.ErrUntrustedKDC)
			case tc.nonce != 0:
				assert.ErrorContains(t, err, "not made for this request")
			default:
				assert.NoError(t, err)
			}
		})
	}
}

// RFC 4556 Section 3.2.3.
func TestReplyKeyRefusesAnotherKindOfReply(t *testing.T) {
	t.Parallel()

	ca := pkinittest.NewAuthority(t, "ca", nil)

	r, _, err := pkinit.NewRequest(ca.KDC(t, realm), pkinit.P256, []byte("body"), nonce, nil, false)
	require.NoError(t, err)

	testCases := []struct {
		name     string
		have     []byte
		expected string
	}{
		{name: "Nothing", expected: "malformed"},
		{name: "PublicKeyEncryption", have: []byte{0x81, 1, 0}, expected: "encrypted the reply key with a public key"},
		{name: "UnknownAlternative", have: []byte{0xa2, 0}, expected: "unknown alternative 2"},
		{name: "NoSignedData", have: []byte{0xa0, 4, 0x30, 2, 0x80, 0}, expected: "malformed CMS content"},
		{name: "Empty", have: []byte{0xa0, 0}, expected: "malformed"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := r.ReplyKey(pkinit.Policy{Anchors: ca.Pool()}, replyOf(tc.have))
			assert.ErrorContains(t, err, tc.expected)
		})
	}
}

func FuzzReplyKey(f *testing.F) {
	f.Add([]byte{0xa0, 4, 0x30, 2, 0x80, 0})

	r, _, err := pkinit.NewRequest(nil, pkinit.P256, []byte("body"), nonce, nil, false)
	require.NoError(f, err)

	f.Fuzz(func(t *testing.T, b []byte) {
		_, err := r.ReplyKey(pkinit.Policy{Anchors: x509.NewCertPool(), Hosts: []string{"dc.example.com"}}, replyOf(b))
		assert.Error(t, err)
	})
}

// An otherName with an id-pkinit-san that is an INTEGER.
func malformedName(t *testing.T) []byte {
	t.Helper()

	name, err := asn1.Marshal(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 2})
	require.NoError(t, err)

	name = append(name, 0xa0, 3, 2, 1, 1)

	b, err := asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassContextSpecific, IsCompound: true, Bytes: name}})
	require.NoError(t, err)

	return b
}

func exchange() pkinittest.Exchange {
	return pkinittest.Exchange{Realm: realm, CName: []string{"user"}, SName: []string{"krbtgt", realm}, ASReq: []byte("request"), EType: etypeID.AES256_CTS_HMAC_SHA1_96}
}

func replyOf(value []byte) pkinit.Reply {
	return pkinit.Reply{
		PAData: value, EType: etypeID.AES256_CTS_HMAC_SHA1_96, ASReq: []byte("request"), Realm: realm,
		CName: types.PrincipalName{NameType: nametype.KRB_NT_PRINCIPAL, NameString: []string{"user"}},
		SName: types.PrincipalName{NameType: nametype.KRB_NT_SRV_INST, NameString: []string{"krbtgt", realm}},
	}
}
