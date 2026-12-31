// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package types

import (
	"encoding/binary"
	"fmt"

	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/iana/patype"
)

// SupportedETypes is the value of the PA-SUPPORTED-ENCTYPES pre-authentication data of MS-KILE Section 2.2.7: a
// bitmask of the encryption types and capabilities a party supports.
//
// The zero value means "not advertised", which is distinct from "supports nothing". A party that never sent the
// pre-authentication data cannot be intersected with, so callers check IsZero before acting on one.
type SupportedETypes uint32

// NewSupportedETypesFromIDs builds a bitmask advertising the encryption types given. Encryption types with no bit
// assigned by MS-KILE Section 2.2.7 are skipped: the specification requires that all other bits be zero when sent.
//
// MS-KILE §2.2.7 (MUST / FULL): bits that are not defined are never set.
func NewSupportedETypesFromIDs(ids []int32) SupportedETypes {
	var s SupportedETypes

	for _, id := range ids {
		for bit, etype := range supportedETypeIDs {
			if etype == id {
				s |= SupportedETypes(bit)
			}
		}
	}

	return s
}

// UnmarshalSupportedETypes reads the four octet little-endian value MS-KILE Section 2.2.7 defines.
func UnmarshalSupportedETypes(b []byte) (SupportedETypes, error) {
	// ASVS v5.0.0-1.4.1 (L2 / FULL): the length is checked before the value is read.
	// ASVS v5.0.0-2.2.1 (L1 / FULL): only a value of exactly four octets is accepted.
	if len(b) != supportedETypeLen {
		return 0, fmt.Errorf("PA-SUPPORTED-ENCTYPES is %d octets rather than %d", len(b), supportedETypeLen)
	}

	return SupportedETypes(binary.LittleEndian.Uint32(b)), nil
}

// SupportedETypesFromPAData returns the value of the PA-SUPPORTED-ENCTYPES entry in the sequence, or zero when
// there is none. A malformed entry is treated as absent: the data is advisory, used only to hint to a KDC which
// encryption types two other parties share, so refusing the exchange over it would trade a working authentication
// for a hint.
func SupportedETypesFromPAData(pas PADataSequence) SupportedETypes {
	for _, pa := range pas {
		if pa.PADataType != patype.PA_SUPPORTED_ETYPES {
			continue
		}

		s, err := UnmarshalSupportedETypes(pa.PADataValue)
		if err != nil {
			return 0
		}

		return s
	}

	return 0
}

// PAData returns the pre-authentication data entry advertising these encryption types.
func (s SupportedETypes) PAData() PAData {
	return PAData{
		PADataType:  patype.PA_SUPPORTED_ETYPES,
		PADataValue: s.Marshal(),
	}
}

// Marshal returns the four octet little-endian encoding.
//
// MS-KILE §2.2.8 (SHOULD / FULL): the value is the four octets of the flags and not an ASN.1 integer, as MS-KILE §2.2.7
// describes.
func (s SupportedETypes) Marshal() []byte {
	b := make([]byte, supportedETypeLen)
	binary.LittleEndian.PutUint32(b, uint32(s))

	return b
}

// IsZero reports whether nothing was advertised. MS-KILE draws no distinction between an absent
// PA-SUPPORTED-ENCTYPES and one advertising no encryption types, so both mean "unknown" rather than "none".
func (s SupportedETypes) IsZero() bool {
	return s == 0
}

// Contains reports whether the encryption type given is advertised.
func (s SupportedETypes) Contains(id int32) bool {
	for bit, etype := range supportedETypeIDs {
		if etype == id {
			return uint32(s)&bit != 0
		}
	}

	return false
}

// ETypeIDs returns the encryption types advertised, in the order iana/etypeID assigns them so that the result is
// deterministic. Capability bits that name no encryption type are omitted.
//
// MS-KILE §2.2.7 (MUST / FULL): bits that are not defined are ignored.
func (s SupportedETypes) ETypeIDs() []int32 {
	ids := make([]int32, 0, len(supportedETypeIDs))

	for _, id := range []int32{
		etypeID.DES_CBC_CRC,
		etypeID.DES_CBC_MD5,
		etypeID.AES128_CTS_HMAC_SHA1_96,
		etypeID.AES256_CTS_HMAC_SHA1_96,
		etypeID.AES128_CTS_HMAC_SHA256_128,
		etypeID.AES256_CTS_HMAC_SHA384_192,
		etypeID.RC4_HMAC,
	} {
		if s.Contains(id) {
			ids = append(ids, id)
		}
	}

	return ids
}

// Intersect returns the encryption types both parties advertise.
//
// Only the encryption type bits participate; the capability bits of MS-KILE Section 2.2.7 are dropped, because
// they describe what each party can do rather than what they have in common, and this library advertises none of
// them.
//
// A zero receiver or argument means that party advertised nothing, so there is nothing to intersect and the other
// party's encryption types are returned unchanged. Returning an empty intersection instead would advertise that no
// encryption type is common, which is a stronger claim than the absence of the data supports.
func (s SupportedETypes) Intersect(o SupportedETypes) SupportedETypes {
	switch {
	case s.IsZero():
		return o & SupportedETypes(supportedETypeMask)
	case o.IsZero():
		return s & SupportedETypes(supportedETypeMask)
	default:
		return s & o & SupportedETypes(supportedETypeMask)
	}
}
