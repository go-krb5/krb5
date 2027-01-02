// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package types

import (
	"time"

	"github.com/go-krb5/krb5/iana/etypeID"
)

const netBIOSLength = 16

// KILE AP option bit flags, carried in the AD-AUTH-DATA-AP-OPTIONS authorization data of MS-KILE Section 2.2.5.
const (
	// ADAPOptionsCBT indicates that the client expects the applications running on it to include channel binding
	// information in AP requests whenever Kerberos authentication takes place over an outer channel such as TLS.
	// It says nothing about whether this particular request carries a binding.
	ADAPOptionsCBT uint32 = 0x4000

	// ADAPOptionsUnverifiedTargetName indicates the client could not verify the service principal name it is
	// authenticating to. This library never sets it and is declared for completeness of MS-KILE Section 2.2.5.
	ADAPOptionsUnverifiedTargetName uint32 = 0x8000
)

const adAPOptionsLen = 4

const maxAuthenticatorTimeLead = time.Second

// PAForUserAuthPackage is the only authentication package MS-SFU Section 2.2.1 defines for PA-FOR-USER.
//
// MS-SFU §2.2.1 (MUST / FULL): the authentication package is always Kerberos.
const PAForUserAuthPackage = "Kerberos"

// AnonymousRealm is the realm of a client from anonymous PKINIT, which has shown nothing about who it is.
//
// RFC8062 §3 (INFO / FULL): the anonymous realm has its name.
const AnonymousRealm = "WELLKNOWN:ANONYMOUS"

const (
	principalNameTGS       = "krbtgt"
	principalNameWellKnown = "WELLKNOWN"
	principalNameAnonymous = "ANONYMOUS"
)

// Supported encryption type bit flags, as carried in the msDS-SupportedEncryptionTypes attribute and in the
// PA-SUPPORTED-ENCTYPES pre-authentication data described by MS-KILE Section 2.2.7. The letters in the comments are
// the labels MS-KILE gives each bit in its diagram.
//
// Only the first eight bits describe encryption types. The remainder advertise unrelated capabilities and are
// preserved but never intersected, since ANDing "claims supported" with another party's value says nothing about
// encryption.
//
// MS-KILE §2.2.7 (INFO / FULL): all flags are defined, from A to L.
const (
	SupportedETypeDESCBCCRC              uint32 = 0x00000001 // A.
	SupportedETypeDESCBCMD5              uint32 = 0x00000002 // B.
	SupportedETypeRC4HMAC                uint32 = 0x00000004 // C.
	SupportedETypeAES128CTSHMACSHA196    uint32 = 0x00000008 // D.
	SupportedETypeAES256CTSHMACSHA196    uint32 = 0x00000010 // E.
	SupportedETypeAES256CTSHMACSHA196SK  uint32 = 0x00000020 // J.
	SupportedETypeAES128CTSHMACSHA256128 uint32 = 0x00000040 // K.
	SupportedETypeAES256CTSHMACSHA384192 uint32 = 0x00000080 // L.

	SupportedETypeFAST                           uint32 = 0x00010000 // F.
	SupportedETypeCompoundIdentity               uint32 = 0x00020000 // G.
	SupportedETypeClaims                         uint32 = 0x00040000 // H.
	SupportedETypeResourceSIDCompressionDisabled uint32 = 0x00080000 // I.
)

const supportedETypeMask = SupportedETypeDESCBCCRC | SupportedETypeDESCBCMD5 | SupportedETypeRC4HMAC |
	SupportedETypeAES128CTSHMACSHA196 | SupportedETypeAES256CTSHMACSHA196 |
	SupportedETypeAES128CTSHMACSHA256128 | SupportedETypeAES256CTSHMACSHA384192

const supportedETypeLen = 4

var authenticatorTimes = authenticatorClock{now: time.Now}

var supportedETypeIDs = map[uint32]int32{
	SupportedETypeDESCBCCRC:              etypeID.DES_CBC_CRC,
	SupportedETypeDESCBCMD5:              etypeID.DES_CBC_MD5,
	SupportedETypeRC4HMAC:                etypeID.RC4_HMAC,
	SupportedETypeAES128CTSHMACSHA196:    etypeID.AES128_CTS_HMAC_SHA1_96,
	SupportedETypeAES256CTSHMACSHA196:    etypeID.AES256_CTS_HMAC_SHA1_96,
	SupportedETypeAES128CTSHMACSHA256128: etypeID.AES128_CTS_HMAC_SHA256_128,
	SupportedETypeAES256CTSHMACSHA384192: etypeID.AES256_CTS_HMAC_SHA384_192,
}
