// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package pkinit

import (
	"crypto"
	"crypto/x509/pkix"
	"encoding/asn1"
)

const tgsName = "krbtgt"

// The tags of the alternatives of PA-PK-AS-REP.
const (
	tagDHInfo     = 0
	tagEncKeyPack = 1
)

var (
	oidAuthData  = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 1}
	oidDHKeyData = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 2}
	oidKPKdc     = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 5}
	oidSAN       = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 2}

	oidSubjectAltName = asn1.ObjectIdentifier{2, 5, 29, 17}

	oidSHA256 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}

	oidDHPublicNumber = asn1.ObjectIdentifier{1, 2, 840, 10046, 2, 1}
	oidECPublicKey    = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
)

type kdf struct {
	oid  asn1.ObjectIdentifier
	hash crypto.Hash
}

// RFC8636 §6 (MUST / FULL): id-pkinit-kdf-ah-sha256 is supported, as are those with SHA-384 and SHA-512. The one with SHA-1
// is not offered.
var kdfs = []kdf{
	{oid: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 6, 2}, hash: crypto.SHA256},
	{oid: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 6, 4}, hash: crypto.SHA384},
	{oid: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 6, 3}, hash: crypto.SHA512},
}

// The signature algorithms that are accepted from the KDC: those of ECDSA and RSA with SHA-2. It can sign with SHA-1 if it
// doesn't know that the client has these.
//
// RFC5754 §3.2 (MUST / FULL): the parameters are NULL for RSA.
// RFC5754 §3.3 (MUST / FULL): there are no parameters for ECDSA.
var supportedCMSTypes = []pkix.AlgorithmIdentifier{
	{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}, Parameters: asn1.NullRawValue},
	{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}, Parameters: asn1.NullRawValue},
	{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}, Parameters: asn1.NullRawValue},
	{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}},
	{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}},
	{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}},
}
