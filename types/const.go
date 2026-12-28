// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package types

import (
	"time"

	"github.com/go-krb5/krb5/iana/etypeID"
)

// netBIOSLength is the number of octets in a NetBIOS address, RFC 4120 Section 7.1.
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

// adAPOptionsLen is the width MS-KILE Section 3.2.5.2 fixes for the value: four octets, little-endian.
const adAPOptionsLen = 4

// maxAuthenticatorTimeLead is how far the last time issued may be ahead of the clock and still be counted on from. The
// clock being further behind than this means it was set back, and it is followed.
const maxAuthenticatorTimeLead = time.Second

// PAForUserAuthPackage is the only authentication package MS-SFU Section 2.2.1 defines for PA-FOR-USER.
const PAForUserAuthPackage = "Kerberos"

const (
	principalNameTGS       = "krbtgt"
	principalNameWellKnown = "WELLKNOWN"
)

// Supported encryption type bit flags, as carried in the msDS-SupportedEncryptionTypes attribute and in the
// PA-SUPPORTED-ENCTYPES pre-authentication data described by MS-KILE Section 2.2.7. The letters in the comments are
// the labels MS-KILE gives each bit in its diagram.
//
// Only the first eight bits describe encryption types. The remainder advertise unrelated capabilities and are
// preserved but never intersected, since ANDing "claims supported" with another party's value says nothing about
// encryption.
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

// supportedETypeMask selects the bits that name an encryption type. It excludes AES256CTSHMACSHA196SK, which
// MS-KILE Section 2.2.7 describes as a policy instruction; "Enforce AES session keys when legacy ciphers are in
// use"; rather than as an encryption type the peer can decrypt with. Treating it as one would advertise an
// encryption type that does not exist.
const supportedETypeMask = SupportedETypeDESCBCCRC | SupportedETypeDESCBCMD5 | SupportedETypeRC4HMAC |
	SupportedETypeAES128CTSHMACSHA196 | SupportedETypeAES256CTSHMACSHA196 |
	SupportedETypeAES128CTSHMACSHA256128 | SupportedETypeAES256CTSHMACSHA384192

// supportedETypeLen is the width MS-KILE Section 2.2.7 fixes for the value: a 32 bit unsigned integer.
const supportedETypeLen = 4

// authenticatorTimes is shared by the whole process, as a server tells the authenticators of a client apart by time
// whichever goroutine or client.Client they came from.
var authenticatorTimes = authenticatorClock{now: time.Now}

// supportedETypeIDs maps each encryption type bit to the encryption type it names.
var supportedETypeIDs = map[uint32]int32{
	SupportedETypeDESCBCCRC:              etypeID.DES_CBC_CRC,
	SupportedETypeDESCBCMD5:              etypeID.DES_CBC_MD5,
	SupportedETypeRC4HMAC:                etypeID.RC4_HMAC,
	SupportedETypeAES128CTSHMACSHA196:    etypeID.AES128_CTS_HMAC_SHA1_96,
	SupportedETypeAES256CTSHMACSHA196:    etypeID.AES256_CTS_HMAC_SHA1_96,
	SupportedETypeAES128CTSHMACSHA256128: etypeID.AES128_CTS_HMAC_SHA256_128,
	SupportedETypeAES256CTSHMACSHA384192: etypeID.AES256_CTS_HMAC_SHA384_192,
}
