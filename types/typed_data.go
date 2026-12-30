// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package types

import "github.com/go-krb5/x/encoding/asn1"

// TypedData implements RFC 4120 type: https://tools.ietf.org/html/rfc4120#section-5.9.1
//
// RFC4120 §5.9.1 (MAY / PARTIAL): an application can decode the e-data of an error as TYPED-DATA with this. The library
// does not use it.
type TypedData struct {
	DataType  int32  `asn1:"explicit,tag:0"`
	DataValue []byte `asn1:"optional,explicit,tag:1"`
}

// TypedDataSequence implements RFC 4120 type: https://tools.ietf.org/html/rfc4120#section-5.9.1
type TypedDataSequence []TypedData

// Unmarshal bytes into the TypedDataSequence.
//
// ASVS v5.0.0-1.5.2 (L2 / FULL): the data is only decoded to this fixed type.
func (a *TypedDataSequence) Unmarshal(b []byte) error {
	_, err := asn1.Unmarshal(b, a, asn1.WithUnmarshalAllowTypeGeneralString(true))
	return err
}
