// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package cms

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// RFC 5652 Section 5 and RFC 5349 Section 3.
func TestSign(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		have     crypto.Signer
		expected string
	}{
		{name: "RSA", have: must(rsa.GenerateKey(rand.Reader, 2048)), expected: "2.16.840.1.101.3.4.2.1"},
		{name: "P256", have: must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)), expected: "2.16.840.1.101.3.4.2.1"},
		{name: "P384", have: must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader)), expected: "2.16.840.1.101.3.4.2.2"},
		{name: "P521", have: must(ecdsa.GenerateKey(elliptic.P521(), rand.Reader)), expected: "2.16.840.1.101.3.4.2.3"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			signer := signerOf(t, tc.have)

			b, err := Sign(contentType(), []byte("content"), signer)
			require.NoError(t, err)

			actual, err := Parse(b)
			require.NoError(t, err)
			assert.Equal(t, contentType(), actual.ContentType)
			assert.Equal(t, []byte("content"), actual.Content)
			assert.Equal(t, signer.Certificates, actual.Certificates)
			assert.Equal(t, tc.expected, actual.signers[0].DigestAlgorithm.Algorithm.String())

			cert, err := actual.Verify(false)
			require.NoError(t, err)
			assert.Equal(t, signer.Certificates[0], cert)
		})
	}
}

// RFC 4556 Section 3.2.1.
func TestSignLeavesOutTheRoot(t *testing.T) {
	t.Parallel()

	root := certificate(t, must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)), "root")
	signer := signerOf(t, must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)))
	signer.Certificates = append(signer.Certificates, root)

	b, err := Sign(contentType(), []byte("content"), signer)
	require.NoError(t, err)

	actual, err := Parse(b)
	require.NoError(t, err)
	assert.Equal(t, signer.Certificates[:1], actual.Certificates)
}

func TestSignRefusesAKeyThatItCannotUse(t *testing.T) {
	t.Parallel()

	_, edwards, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	other := signerOf(t, must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)))
	other.Key = must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))

	testCases := []struct {
		name     string
		have     *Signer
		expected string
	}{
		{name: "Ed25519", have: &Signer{Key: edwards, Certificates: other.Certificates}, expected: "only RSA and ECDSA can"},
		{name: "OtherCertificate", have: other, expected: "not that of the key"},
		{name: "NoCertificate", have: &Signer{Key: other.Key}, expected: "no key or certificate"},
		{name: "NoKey", have: &Signer{Certificates: other.Certificates}, expected: "no key or certificate"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := Sign(contentType(), []byte("content"), tc.have)
			assert.ErrorContains(t, err, tc.expected)
		})
	}
}

// RFC 8062 Section 4.1.1.
func TestUnsigned(t *testing.T) {
	t.Parallel()

	b, err := Sign(contentType(), []byte("content"), nil)
	require.NoError(t, err)

	actual, err := Parse(b)
	require.NoError(t, err)
	assert.Equal(t, []byte("content"), actual.Content)
	assert.Empty(t, actual.Certificates)

	_, err = actual.Verify(true)
	assert.ErrorIs(t, err, ErrUnsigned)
}

// RFC 5652 Section 5.3 has the identifier of the key as the other way to name the signer.
func TestVerifyAMessageOfOpenSSL(t *testing.T) {
	t.Parallel()

	b, err := base64.StdEncoding.DecodeString(fromOpenSSL)
	require.NoError(t, err)

	actual, err := Parse(b)
	require.NoError(t, err)
	assert.Equal(t, "content", string(actual.Content))

	cert, err := actual.Verify(false)
	require.NoError(t, err)
	assert.Equal(t, "ec", cert.Subject.CommonName)
}

// RFC 5652 Sections 5.3, 5.6, 11.1 and 11.2.
func TestVerifyRefuses(t *testing.T) {
	t.Parallel()

	signer := signerOf(t, must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)))
	impostor := signerOf(t, must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)))
	kdcContent := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 2}

	sum := hash(crypto.SHA256, []byte("content"))

	// Signs attributes that Sign would never make.
	resign := func(attrs ...attribute) func(s *SignedData) {
		return func(s *SignedData) {
			b := must(asn1.MarshalWithParams(attrs, "set"))
			s.signers[0].SignedAttrs = asn1.RawValue{FullBytes: retag(b, 0xa0)}
			s.signers[0].Signature = must(signer.Key.Sign(rand.Reader, hash(crypto.SHA256, b), crypto.SHA256))
		}
	}

	ct := attribute{Type: oidContentType, Values: []asn1.RawValue{{FullBytes: must(asn1.Marshal(contentType()))}}}
	md := attribute{Type: oidMessageDigest, Values: []asn1.RawValue{{FullBytes: must(asn1.Marshal(sum))}}}

	testCases := []struct {
		name     string
		have     func(s *SignedData)
		expected string
	}{
		{name: "Valid", have: func(*SignedData) {}},
		{name: "ValidAttributes", have: resign(ct, md)},
		{name: "Heimdal", have: func(s *SignedData) {
			sum := hash(crypto.SHA512, []byte("content"))
			resign(ct, attribute{Type: oidMessageDigest, Values: []asn1.RawValue{{FullBytes: must(asn1.Marshal(sum))}}})(s)

			s.signers[0].DigestAlgorithm.Algorithm = digests[2].oid
			s.signers[0].SID = asn1.RawValue{Class: asn1.ClassContextSpecific, IsCompound: true, Bytes: must(asn1.Marshal(signer.Certificates[0].SubjectKeyId))}
		}},
		// RFC 5754 Section 2 and 3.2.
		{name: "ParametersOfTheDigest", have: func(s *SignedData) { s.signers[0].DigestAlgorithm.Parameters = asn1.NullRawValue }},
		{name: "ParametersOfTheSignature", have: func(s *SignedData) { s.signers[0].SignatureAlgorithm.Parameters = asn1.NullRawValue }},
		{name: "NoParametersOfTheSignature", have: func(s *SignedData) { s.signers[0].SignatureAlgorithm.Parameters = asn1.RawValue{} }},
		{name: "OtherKeyIdentifier", have: func(s *SignedData) {
			s.signers[0].SID = asn1.RawValue{Class: asn1.ClassContextSpecific, Bytes: []byte("other")}
		}, expected: "certificate of the signer is missing"},
		{name: "OtherContent", have: func(s *SignedData) { s.Content = []byte("other") }, expected: "not what was signed"},
		{name: "OtherContentType", have: func(s *SignedData) { s.ContentType = kdcContent }, expected: "rather than"},
		{name: "OtherSignature", have: func(s *SignedData) { s.signers[0].Signature[10] ^= 1 }, expected: "signature of the content is invalid"},
		{name: "OtherAttributes", have: func(s *SignedData) {
			attrs := must(signedAttributes(contentType(), hash(crypto.SHA256, []byte("other"))))
			s.signers[0].SignedAttrs = asn1.RawValue{FullBytes: retag(attrs, 0xa0)}
			s.Content = []byte("other")
		}, expected: "signature of the content is invalid"},
		{name: "NoAttributes", have: func(s *SignedData) {
			s.signers[0].SignedAttrs = asn1.RawValue{}
			s.signers[0].Signature = must(signer.Key.Sign(rand.Reader, sum, crypto.SHA256))
		}, expected: "no signed attributes"},
		{name: "NoContentType", have: resign(md), expected: "1.2.840.113549.1.9.3 is missing"},
		{name: "NoDigest", have: resign(ct), expected: "1.2.840.113549.1.9.4 is missing"},
		{name: "TwoDigests", have: resign(ct, md, md), expected: "more or less than one value"},
		{name: "TwoValues", have: resign(ct, attribute{Type: oidMessageDigest, Values: append(md.Values, md.Values...)}), expected: "more or less than one value"},
		{name: "NoValue", have: resign(ct, attribute{Type: oidMessageDigest}), expected: "more or less than one value"},
		{name: "NoCertificate", have: func(s *SignedData) { s.Certificates = nil }, expected: "certificate of the signer is missing"},
		{name: "OtherCertificate", have: func(s *SignedData) { s.Certificates = impostor.Certificates }, expected: "certificate of the signer is missing"},
		{name: "SameNameAndSerialNumber", have: func(s *SignedData) {
			s.Certificates[0] = impostor.Certificates[0]
			s.signers[0].SID = asn1.RawValue{FullBytes: must(asn1.Marshal(issuerAndSerialNumber{
				Issuer: asn1.RawValue{FullBytes: impostor.Certificates[0].RawIssuer}, SerialNumber: impostor.Certificates[0].SerialNumber,
			}))}
		}, expected: "signature of the content is invalid"},
		{name: "OtherVersion", have: func(s *SignedData) { s.signers[0].Version = 2 }, expected: "version 2"},
		{name: "TwoSigners", have: func(s *SignedData) { s.signers = append(s.signers, s.signers[0]) }, expected: "2 signers"},
		{name: "OtherAlgorithm", have: func(s *SignedData) { s.signers[0].SignatureAlgorithm.Algorithm = oidRSA }, expected: "signature of the content is invalid"},
		{name: "UnknownAlgorithm", have: func(s *SignedData) { s.signers[0].SignatureAlgorithm.Algorithm = contentType() }, expected: "not supported"},
		{name: "MixedAlgorithms", have: func(s *SignedData) { s.signers[0].DigestAlgorithm.Algorithm = digests[1].oid }, expected: "not what was signed"},
		{name: "MD5", have: func(s *SignedData) {
			s.signers[0].DigestAlgorithm.Algorithm = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 5}
		}, expected: "not supported"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			b, err := Sign(contentType(), []byte("content"), signer)
			require.NoError(t, err)

			have, err := Parse(b)
			require.NoError(t, err)

			tc.have(have)

			_, err = have.Verify(false)
			if tc.expected == "" {
				assert.NoError(t, err)

				return
			}

			assert.ErrorContains(t, err, tc.expected)
		})
	}
}

func TestVerifyOnlyAcceptsSHA1WhenItIsAllowed(t *testing.T) {
	t.Parallel()

	signer := signerOf(t, must(rsa.GenerateKey(rand.Reader, 2048)))

	b, err := Sign(contentType(), []byte("content"), signer)
	require.NoError(t, err)

	have, err := Parse(b)
	require.NoError(t, err)

	attrs := must(signedAttributes(contentType(), hash(crypto.SHA1, []byte("content"))))
	have.signers[0].DigestAlgorithm = pkix.AlgorithmIdentifier{Algorithm: digests[3].oid}
	have.signers[0].SignedAttrs = asn1.RawValue{FullBytes: retag(attrs, 0xa0)}
	have.signers[0].Signature = must(signer.Key.Sign(rand.Reader, hash(crypto.SHA1, attrs), crypto.SHA1))

	_, err = have.Verify(false)
	assert.ErrorIs(t, err, ErrSHA1)

	_, err = have.Verify(true)
	assert.NoError(t, err)
}

func TestVerifyWithAKnownCertificate(t *testing.T) {
	t.Parallel()

	signer := signerOf(t, must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)))

	b, err := Sign(contentType(), []byte("content"), signer)
	require.NoError(t, err)

	have, err := Parse(b)
	require.NoError(t, err)

	have.Certificates = nil

	cert, err := have.Verify(false, signer.Certificates...)
	require.NoError(t, err)
	assert.Equal(t, signer.Certificates[0], cert)
}

func TestParseRefusesMalformedContent(t *testing.T) {
	t.Parallel()

	valid, err := Sign(contentType(), []byte("content"), nil)
	require.NoError(t, err)

	testCases := []struct {
		name string
		have []byte
	}{
		{name: "Empty"},
		{name: "Short", have: valid[:len(valid)-1]},
		{name: "Long", have: append(append([]byte(nil), valid...), 0)},
		{name: "OtherType", have: must(asn1.Marshal(contentInfo{ContentType: contentType(), Content: asn1.RawValue{Class: asn1.ClassContextSpecific, IsCompound: true}}))},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := Parse(tc.have)
			assert.ErrorIs(t, err, errMalformed)
		})
	}
}

func FuzzParse(f *testing.F) {
	b, err := base64.StdEncoding.DecodeString(fromOpenSSL)
	require.NoError(f, err)
	f.Add(b)

	unsigned, err := Sign(contentType(), []byte("content"), nil)
	require.NoError(f, err)
	f.Add(unsigned)

	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := Parse(b)
		if err != nil {
			return
		}

		if _, err = s.Verify(true); err == nil {
			assert.Equal(t, "content", string(s.Content))
		}
	})
}

func contentType() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 1} }

func signerOf(t *testing.T, key crypto.Signer) *Signer {
	t.Helper()

	return &Signer{Key: key, Certificates: []*x509.Certificate{certificate(t, key, "signer")}}
}

func certificate(t *testing.T, key crypto.Signer, name string) *x509.Certificate {
	t.Helper()

	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: name}, SubjectKeyId: []byte(name), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}

	b, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(b)
	require.NoError(t, err)

	return cert
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}

	return v
}
