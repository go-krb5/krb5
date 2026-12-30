// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package asn1tools

import (
	"slices"

	"github.com/go-krb5/x/encoding/asn1"
)

// MarshalLengthBytes returns the ASN1 encoded bytes for the length 'l'
//
// There are two forms: short (for lengths between 0 and 127), and long definite (for lengths between 0 and 2^1008 -1).
//
// Short form: One octet. Bit 8 has value "0" and bits 7-1 give the length.
//
// Long form: Two to 127 octets. Bit 8 of first octet has value "1" and bits 7-1 give the number of additional length octets. Second and following octets give the length, base 256, most significant digit first.
func MarshalLengthBytes(l int) []byte {
	if l <= 127 {
		return []byte{byte(l)} //nolint:gosec // G115: at most 127.
	}

	var b []byte

	p := 1
	for i := 1; i < 127; {
		b = append([]byte{byte((l % (p * 256)) / p)}, b...) //nolint:gosec // G115: a remainder below 256.
		p *= 256

		l -= l % p
		if l <= 0 {
			break
		}
	}

	return append([]byte{byte(128 + len(b))}, b...) //nolint:gosec // G115: at most eight more.
}

// GetLengthFromASN returns the length of a slice of ASN1 encoded bytes from the ASN1 length header it contains.
//
// ASVS v5.0.0-1.4.2 (L2 / NONE): a header with more than seven octets of length overflows the result, which can then be
// negative. The library doesn't use this function.
func GetLengthFromASN(b []byte) int {
	if len(b) < 2 {
		return 0
	}

	if int(b[1]) <= 127 {
		return int(b[1])
	}

	// ASVS v5.0.0-1.4.1 (L2 / FULL): the number of length octets is checked against the input before they are read.
	n := int(b[1]) - 128
	if len(b) < 2+n {
		return 0
	}

	// The bytes that indicate the length.
	lb := b[2 : 2+n]
	base := 1

	l := 0
	for _, octet := range slices.Backward(lb) {
		l += int(octet) * base
		base *= 256
	}

	return l
}

// GetNumberBytesInLengthHeader returns the number of bytes in the ASn1 header that indicate the length.
func GetNumberBytesInLengthHeader(b []byte) int {
	if len(b) < 2 {
		return 0
	}

	if int(b[1]) <= 127 {
		return 1
	}

	// ASVS v5.0.0-1.4.1 (L2 / FULL): the number of length octets is checked against the input before it is returned.
	n := 1 + int(b[1]) - 128
	if len(b) < 1+n {
		return 0
	}

	// The bytes that indicate the length.
	return n
}

// Marshal returns the DER encoding of v with the options every Kerberos message in this module is marshaled with.
//
// Slices keep their element types and may hold strings, and a GeneralString is written as its octets unchanged. The
// last means a KerberosString carrying UTF-8, as MIT krb5 and Active Directory send and as unmarshalling already
// accepts, is sent as those octets rather than refused as a non-IA5 string. RFC 4120 Section 5.2.1 permits this and
// warns that it is an interoperability risk.
//
// RFC4120 §5.1.1 (INFO / FULL): every message is encoded with DER.
// RFC4120 §5.2.1 (MAY / FULL): a string with characters outside of IA5String is sent as it is.
// RFC4120 §5.2.3 (INFO / PARTIAL): times are written without fractions, but one that is not in UTC gets its offset
// instead of Z. The library only sets times in UTC, so this is about those a caller gives. Fractions and offsets are
// accepted in messages that are received.
func Marshal(v any) ([]byte, error) {
	return asn1.Marshal(v,
		asn1.WithMarshalSlicePreserveTypes(true),
		asn1.WithMarshalSliceAllowStrings(true),
		asn1.WithMarshalGeneralStringOctets(true),
	)
}

// AddASNAppTag adds an ASN1 encoding application tag value to the raw bytes provided.
func AddASNAppTag(b []byte, tag int) []byte {
	r := asn1.RawValue{
		Class:      asn1.ClassApplication,
		IsCompound: true,
		Tag:        tag,
		Bytes:      b,
	}
	ab, _ := Marshal(r)

	return ab
}

/*
// The Marshal method of golang's asn1 package does not enable you to define wrapping the output in an application tag.
// This method adds that wrapping tag.
func AddASNAppTag(b []byte, tag int) []byte {
	// The ASN1 wrapping consists of 2 bytes:
	// 1st byte -> Identifier Octet - Application Tag
	// 2nd byte -> The length (this will be the size indicated in the input bytes + 2 for the additional bytes we add here.
	// Application Tag:
	//| Bit:        | 8                            | 7                          | 6                                         | 5 | 4 | 3 | 2 | 1             |
	//| Value:      | 0                            | 1                          | 1                                         | From the RFC spec 4120        |
	//| Explanation | Defined by the ASN1 encoding rules for an application tag | A value of 1 indicates a constructed type | The ASN Application tag value |
	// Therefore the value of the byte is an integer = ( Application tag value + 96 )
	//b = append(MarshalLengthBytes(int(b[1])+2), b...)
	b = append(MarshalLengthBytes(len(b)), b...)
	b = append([]byte{byte(96 + tag)}, b...)
	return b
}.
*/
