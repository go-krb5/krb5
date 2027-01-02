// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package cms

import (
	"crypto"
	"crypto/x509"
	"encoding/asn1"
)

const (
	versionIssuerAndSerialNumber = 1
	versionSubjectKeyIdentifier  = 3

	// RFC5652 §5.1 (MUST / FULL): the version is 3, as the content type is never id-data and there are no attribute
	// certificates.
	versionSignedData = 3
)

var (
	oidSignedData    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}

	oidRSA = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
)

type digest struct {
	oid  asn1.ObjectIdentifier
	hash crypto.Hash

	// The identifiers of the signature algorithms with this digest.
	rsa, ecdsa asn1.ObjectIdentifier

	// What these are for crypto/x509.
	withRSA, withECDSA x509.SignatureAlgorithm
}

// RFC5349 §3 (MUST / PARTIAL): all signature algorithms of ECDSA with SHA-2 are supported. One that is verified can
// come with the digest algorithm of another hash, as Heimdal does that with RSA.
// RFC5754 §3.2 (MAY / PARTIAL): RSA is supported with SHA-256, SHA-384 and SHA-512, and not with SHA-224.
// RFC5349 §3 (SHOULD / PARTIAL): ecdsa-with-Sha1 is only verified, and only when SHA-1 is allowed.
// RFC4556 §3.1.1 (MUST / PARTIAL): sha-1WithRSAEncryption is only verified, and only when SHA-1 is allowed. SHA-256,
// SHA-384 and SHA-512 are there as well.
// RFC5754 §2.2 (INFO / FULL): SHA-256 has its identifier.
// RFC5754 §2.3 (INFO / FULL): SHA-384 has its identifier.
// RFC5754 §2.4 (INFO / FULL): SHA-512 has its identifier.
// ASVS v5.0.0-11.4.1 (L1 / PARTIAL): MD5 is never accepted, and SHA-1 only when it is allowed.
// ASVS v5.0.0-9.1.2 (L1 / FULL): a signature algorithm that isn't listed is refused.
var digests = []digest{
	{
		oid: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}, hash: crypto.SHA256,
		rsa: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}, withRSA: x509.SHA256WithRSA,
		ecdsa: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}, withECDSA: x509.ECDSAWithSHA256,
	},
	{
		oid: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}, hash: crypto.SHA384,
		rsa: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}, withRSA: x509.SHA384WithRSA,
		ecdsa: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}, withECDSA: x509.ECDSAWithSHA384,
	},
	{
		oid: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}, hash: crypto.SHA512,
		rsa: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}, withRSA: x509.SHA512WithRSA,
		ecdsa: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}, withECDSA: x509.ECDSAWithSHA512,
	},
	{
		oid: asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}, hash: crypto.SHA1,
		rsa: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 5}, withRSA: x509.SHA1WithRSA,
		ecdsa: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 1}, withECDSA: x509.ECDSAWithSHA1,
	},
}
