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

// Encryption type and checksum type ID 0 is reserved by RFC 3961 and must never resolve to an implementation.
const (
	etypeIDReserved      int32 = 0
	chksumtypeIDReserved int32 = 0
)

var allowIterationCountsBelowDefault atomic.Bool

var (
	// ASVS v5.0.0-15.4.1: Shared state is synchronized. The registry is only accessed while holding this lock.
	muRegistryEType sync.RWMutex

	// registryEType holds only the encryption types RFC 8429 does not deprecate. des3-cbc-sha1-kd and rc4-hmac are
	// implemented by this library but are not registered by default; see the RegisterDeprecated* helpers.
	//
	// ASVS v5.0.0-9.1.2, v5.0.0-11.3.1, v5.0.0-11.4.1: The default allowlist has neither single DES, triple DES, RC4,
	// MD4 nor MD5.
	registryEType = map[int32]etype.EType{
		// DEFAULT MISS ASVS v5.0.0-11.2.3, v5.0.0-11.3.2, v5.0.0-11.3.5, v5.0.0-11.4.1, v5.0.0-11.4.4: AES-128 is a
		// legacy cipher in ASVS, the MAC is 96 bits of HMAC-SHA1 over the plaintext rather than the ciphertext, and
		// keys are derived with SHA-1. It is enabled for interoperability. Disable it with DeleteEType.
		etypeID.AES128_CTS_HMAC_SHA1_96: &Aes128CtsHmacSha96{},
		// DEFAULT MISS ASVS v5.0.0-11.2.3, v5.0.0-11.3.5, v5.0.0-11.4.1, v5.0.0-11.4.4: The MAC is 96 bits of HMAC-SHA1
		// over the plaintext rather than the ciphertext, and keys are derived with SHA-1. It is enabled for
		// interoperability. Disable it with DeleteEType.
		etypeID.AES256_CTS_HMAC_SHA1_96: &Aes256CtsHmacSha96{},
		// ASVS v5.0.0-11.2.3, v5.0.0-11.3.3, v5.0.0-11.3.5, v5.0.0-11.4.1: 128 bits of security, with HMAC-SHA256 in
		// encrypt-then-MAC order.
		//
		// DEFAULT MISS ASVS v5.0.0-11.3.2: AES-128 is a legacy cipher in ASVS, which prefers AES-256. Disable it with
		// DeleteEType.
		etypeID.AES128_CTS_HMAC_SHA256_128: &Aes128CtsHmacSha256128{},
		// ASVS v5.0.0-11.2.3, v5.0.0-11.3.3, v5.0.0-11.3.5, v5.0.0-11.4.1: At least 192 bits of security, with
		// HMAC-SHA384 in encrypt-then-MAC order.
		etypeID.AES256_CTS_HMAC_SHA384_192: &Aes256CtsHmacSha384192{},
	}

	// ASVS v5.0.0-15.4.1: Shared state is synchronized. The registry is only accessed while holding this lock.
	muRegistryChecksumEType sync.RWMutex

	// registryChecksumEType mirrors registryEType: the checksum types belonging to the deprecated encryption types are
	// not registered by default.
	registryChecksumEType = map[int32]etype.EType{
		// DEFAULT MISS ASVS v5.0.0-11.2.3, v5.0.0-11.4.1: HMAC-SHA1 truncated to 96 bits is below 128 bits of security,
		// and SHA-1 is not an approved hash function. Disable it with DeleteChecksumEType.
		chksumtype.HMAC_SHA1_96_AES128: &Aes128CtsHmacSha96{},
		// DEFAULT MISS ASVS v5.0.0-11.2.3, v5.0.0-11.4.1: HMAC-SHA1 truncated to 96 bits is below 128 bits of security,
		// and SHA-1 is not an approved hash function. Disable it with DeleteChecksumEType.
		chksumtype.HMAC_SHA1_96_AES256: &Aes256CtsHmacSha96{},
		// ASVS v5.0.0-11.2.3, v5.0.0-11.4.1, v5.0.0-11.4.3: HMAC-SHA256 with a 128 bit tag is approved for data
		// integrity.
		chksumtype.HMAC_SHA256_128_AES128: &Aes128CtsHmacSha256128{},
		// ASVS v5.0.0-11.2.3, v5.0.0-11.4.1, v5.0.0-11.4.3: HMAC-SHA384 with a 192 bit tag is approved for data
		// integrity.
		chksumtype.HMAC_SHA384_192_AES256: &Aes256CtsHmacSha384192{},
	}
)
