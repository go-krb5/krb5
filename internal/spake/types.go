// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package spake

import (
	"fmt"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/asn1tools"
	"github.com/go-krb5/krb5/types"
)

// Group is the number of a group for SPAKE.
type Group int32

// Challenge is the message of the KDC that has its public key.
type Challenge struct {
	Group Group

	publicKey []byte
	factors   []secondFactor
	encoded   []byte
}

type support struct {
	Groups []int32 `asn1:"explicit,tag:0"`
}

type challenge struct {
	Group     int32          `asn1:"explicit,tag:0"`
	PublicKey []byte         `asn1:"explicit,tag:1"`
	Factors   []secondFactor `asn1:"explicit,tag:2"`
}

type secondFactor struct {
	Type int32  `asn1:"explicit,tag:0"`
	Data []byte `asn1:"explicit,optional,omitempty,tag:1"`
}

type response struct {
	PublicKey []byte              `asn1:"explicit,tag:0"`
	Factor    types.EncryptedData `asn1:"explicit,tag:1"`
}

func marshalChoice(tag int, v any) ([]byte, error) {
	b, err := asn1tools.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("error marshaling the SPAKE message: %w", err)
	}

	return asn1tools.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: tag, IsCompound: true, Bytes: b})
}
