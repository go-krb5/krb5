// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package pkinit

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	"time"

	krbasn1 "github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/types"
)

// RFC4556 §A (MUST / FULL): paChecksum is always present. There is no asChecksum, as it belongs to public key encryption.
type paPKASReq struct {
	SignedAuthPack []byte `asn1:"tag:0"`
}

type authPack struct {
	PKAuthenticator   pkAuthenticator            `asn1:"explicit,tag:0"`
	ClientPublicValue subjectPublicKeyInfo       `asn1:"explicit,tag:1"`
	SupportedCMSTypes []pkix.AlgorithmIdentifier `asn1:"explicit,tag:2"`
	SupportedKDFs     []kdfAlgorithmID           `asn1:"explicit,tag:4"`
}

type pkAuthenticator struct {
	Cusec          int       `asn1:"explicit,tag:0"`
	CTime          time.Time `asn1:"generalized,explicit,tag:1"`
	Nonce          int64     `asn1:"explicit,tag:2"`
	PAChecksum     []byte    `asn1:"explicit,tag:3"`
	FreshnessToken []byte    `asn1:"explicit,optional,omitempty,tag:4"`
	PAChecksum2    checksum2 `asn1:"explicit,optional,omitempty,tag:5"`
}

// The checksum of MS-PKCA Section 2.2.3, for a KDC that doesn't accept SHA-1. That has no tag for it, and 5 is what
// MIT krb5 uses.
type checksum2 struct {
	Checksum  []byte                   `asn1:"explicit,tag:0"`
	Algorithm pkix.AlgorithmIdentifier `asn1:"explicit,tag:1"`
}

type subjectPublicKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

type domainParameters struct {
	P, G, Q *big.Int
}

// RFC8636 §A (INFO / FULL): the types of its module are here, except for those of the errors that list digest algorithms.
type kdfAlgorithmID struct {
	ID asn1.ObjectIdentifier `asn1:"explicit,tag:0"`
}

type dhRepInfo struct {
	DHSignedData  []byte         `asn1:"tag:0"`
	ServerDHNonce []byte         `asn1:"explicit,optional,tag:1"`
	KDF           kdfAlgorithmID `asn1:"explicit,optional,tag:2"`
}

type kdcDHKeyInfo struct {
	PublicKey       asn1.BitString `asn1:"explicit,tag:0"`
	Nonce           int64          `asn1:"explicit,tag:1"`
	DHKeyExpiration time.Time      `asn1:"generalized,explicit,optional,tag:2"`
}

type krb5PrincipalName struct {
	Realm string              `asn1:"general,explicit,tag:0"`
	Name  types.PrincipalName `asn1:"explicit,tag:1"`
}

type otherInfo struct {
	AlgorithmID pkix.AlgorithmIdentifier
	PartyUInfo  []byte `asn1:"explicit,tag:0"`
	PartyVInfo  []byte `asn1:"explicit,tag:1"`
	SuppPubInfo []byte `asn1:"explicit,tag:2"`
}

type suppPubInfo struct {
	EType   int32  `asn1:"explicit,tag:0"`
	ASReq   []byte `asn1:"explicit,tag:1"`
	PKASRep []byte `asn1:"explicit,tag:2"`
}

func (p krb5PrincipalName) marshal() ([]byte, error) {
	return krbasn1.Marshal(p, krbasn1.WithMarshalSlicePreserveTypes(true), krbasn1.WithMarshalSliceAllowStrings(true))
}

// ASVS v5.0.0-1.5.2 (L2 / FULL): the data is only decoded to fixed types.
func unmarshal(b []byte, v any) error {
	rest, err := asn1.Unmarshal(b, v)
	if err != nil {
		return fmt.Errorf("%w: %w", errMalformed, err)
	}

	if len(rest) > 0 {
		return fmt.Errorf("%w: there are %d octets after it", errMalformed, len(rest))
	}

	return nil
}
