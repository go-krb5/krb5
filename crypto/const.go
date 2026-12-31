// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"sync"
	"sync/atomic"

	"github.com/go-krb5/krb5/crypto/etype"
	"github.com/go-krb5/krb5/iana/chksumtype"
	"github.com/go-krb5/krb5/iana/etypeID"
)

const defaultS2Kparams32768 = "00008000"

const (
	etypeIDReserved      int32 = 0
	chksumtypeIDReserved int32 = 0
)

var allowIterationCountsBelowDefault atomic.Bool

var (
	// ASVS v5.0.0-15.4.1 (L3 / FULL): the encryption types are only read and changed while this lock is held.
	muRegistryEType sync.RWMutex

	// ASVS v5.0.0-9.1.2 (L1 / FULL): the default allowlist only has the AES encryption types, and neither DES, RC4 nor
	// one without encryption.
	// ASVS v5.0.0-11.3.1 (L1 / FULL): every type is AES in CBC mode with ciphertext stealing, so there is no ECB and no
	// padding.
	// RFC4757 §8 (RECOMMENDED / FULL): RC4 is not used unless the application calls RegisterDeprecatedRC4HMAC.
	// RFC6649 §5 (SHOULD / FULL): there is no single DES and no RC4-HMAC-EXP.
	// RFC6649 §6 (INFO / FULL): only secure encryption types are enabled by default.
	// RFC4120 §5.2.9 (MUST / FULL): every encryption type protects the integrity of the data.
	// RFC4120 §8.1 (MUST / FULL): AES256-CTS-HMAC-SHA1-96 is supported.
	// RFC4120 §8.1 (SHOULD / PARTIAL): AES128-CTS-HMAC-SHA1-96 is supported, and DES3-CBC-SHA1-KD after a call of
	// RegisterDeprecatedDes3CbcSha1Kd. DES-CBC-MD5 is not implemented.
	// RFC4120 §10 (SHOULD / FULL): single DES is not used, as it is weak.
	// MS-KILE §3.1.5.2 (MUST / FULL): the four AES types are available.
	// MS-KILE §3.1.5.2 (SHOULD / PARTIAL): RC4 is only available after RegisterDeprecatedRC4HMAC, and DES is not
	// implemented. RFC 8429 and RFC 6649 deprecate them.
	// MS-KILE §3.1.5.2 (SHOULD / FULL): all other types are refused unless the application registers them.
	registryEType = map[int32]etype.EType{
		// ASVS v5.0.0-11.2.3 (L2 / PARTIAL): the MAC is shortened to 96 bits. The type is enabled for interoperability,
		// and DeleteEType disables it.
		// ASVS v5.0.0-11.3.2 (L1 / PARTIAL): AES-128 is a legacy cipher in ASVS. DeleteEType disables the type.
		// ASVS v5.0.0-11.3.5 (L3 / PARTIAL): the MAC is over the plaintext. DeleteEType disables the type, which leaves
		// those of RFC 8009.
		// ASVS v5.0.0-11.4.1 (L1 / PARTIAL): SHA-1 is used for the MAC and to derive keys. DeleteEType disables the
		// type.
		etypeID.AES128_CTS_HMAC_SHA1_96: &Aes128CtsHmacSha96{},
		// ASVS v5.0.0-11.2.3 (L2 / PARTIAL): the MAC is shortened to 96 bits. The type is enabled for interoperability,
		// and DeleteEType disables it.
		// ASVS v5.0.0-11.3.5 (L3 / PARTIAL): the MAC is over the plaintext. DeleteEType disables the type, which leaves
		// those of RFC 8009.
		// ASVS v5.0.0-11.4.1 (L1 / PARTIAL): SHA-1 is used for the MAC and to derive keys. DeleteEType disables the
		// type.
		etypeID.AES256_CTS_HMAC_SHA1_96: &Aes256CtsHmacSha96{},
		// ASVS v5.0.0-11.2.3 (L2 / FULL): both the key and the MAC have 128 bits.
		// ASVS v5.0.0-11.3.5 (L3 / FULL): the MAC is over the ciphertext.
		// ASVS v5.0.0-11.3.2 (L1 / PARTIAL): AES-128 is a legacy cipher in ASVS, which prefers AES-256. DeleteEType
		// disables the type.
		etypeID.AES128_CTS_HMAC_SHA256_128: &Aes128CtsHmacSha256128{},
		// ASVS v5.0.0-11.2.3 (L2 / FULL): the key has 256 bits and the MAC has 192.
		// ASVS v5.0.0-11.3.5 (L3 / FULL): the MAC is over the ciphertext.
		etypeID.AES256_CTS_HMAC_SHA384_192: &Aes256CtsHmacSha384192{},
	}

	// ASVS v5.0.0-15.4.1 (L3 / FULL): the checksum types are only read and changed while this lock is held.
	muRegistryChecksumEType sync.RWMutex

	// RFC3961 §3 (MUST / FULL): the checksum type of each encryption type above is available.
	// RFC6649 §5 (SHOULD / FULL): none of the checksum types with CRC-32, MD4 or DES are implemented.
	// RFC8429 §7 (SHOULD / FULL): RSA-MD5, RSA-MD5-DES3 and HMAC-SHA1-DES3 are not implemented.
	// MS-KILE §3.1.5.3 (INFO / PARTIAL): the types with AES are available, and HMAC-MD5 after
	// RegisterDeprecatedRC4HMAC. The ones without a key and those with DES are not implemented.
	registryChecksumEType = map[int32]etype.EType{
		// ASVS v5.0.0-11.2.3 (L2 / PARTIAL): the checksum is shortened to 96 bits. DeleteChecksumEType disables the
		// type.
		// ASVS v5.0.0-11.4.1 (L1 / PARTIAL): the checksum is HMAC-SHA1, and SHA-1 isn't approved for HMAC.
		// DeleteChecksumEType disables the type.
		chksumtype.HMAC_SHA1_96_AES128: &Aes128CtsHmacSha96{},
		// ASVS v5.0.0-11.2.3 (L2 / PARTIAL): the checksum is shortened to 96 bits. DeleteChecksumEType disables the
		// type.
		// ASVS v5.0.0-11.4.1 (L1 / PARTIAL): the checksum is HMAC-SHA1, and SHA-1 isn't approved for HMAC.
		// DeleteChecksumEType disables the type.
		chksumtype.HMAC_SHA1_96_AES256: &Aes256CtsHmacSha96{},
		// ASVS v5.0.0-11.2.3 (L2 / FULL): both the key and the checksum have 128 bits.
		// ASVS v5.0.0-11.4.3 (L2 / FULL): HMAC-SHA256 is approved, and the 128 bits that remain are enough to resist a
		// second preimage.
		chksumtype.HMAC_SHA256_128_AES128: &Aes128CtsHmacSha256128{},
		// ASVS v5.0.0-11.2.3 (L2 / FULL): the key has 256 bits and the checksum has 192.
		// ASVS v5.0.0-11.4.3 (L2 / FULL): HMAC-SHA384 is approved, and the 192 bits that remain are enough to resist a
		// second preimage.
		chksumtype.HMAC_SHA384_192_AES256: &Aes256CtsHmacSha384192{},
	}
)
