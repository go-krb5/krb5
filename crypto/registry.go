// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/go-krb5/krb5/crypto/etype"
	"github.com/go-krb5/krb5/iana/chksumtype"
	"github.com/go-krb5/krb5/iana/etypeID"
)

// AddEType registers an etype.EType implementation against an encryption type ID, replacing any implementation
// previously registered against that ID. It allows an application to support encryption types this library does not
// implement, or to substitute its own implementation of one that it does.
//
// The encryption type ID 0 is reserved by RFC 3961 and cannot be registered.
//
// The registered value is shared by every caller of GetEType, so implementations must be stateless and safe for
// concurrent use. Registration is safe to perform concurrently with use of the registry, though changing the registry
// while Kerberos exchanges are in flight may cause those exchanges to fail.
//
// ASVS v5.0.0-11.2.2: Crypto agility. Algorithms can be added or replaced at runtime without a change to the library.
func AddEType(id int32, e etype.EType) (err error) {
	if e == nil {
		return errors.New("no EType provided")
	}

	if id == etypeIDReserved {
		return fmt.Errorf("cannot register reserved EType: %d", id)
	}

	muRegistryEType.Lock()
	defer muRegistryEType.Unlock()

	registryEType[id] = e

	return nil
}

// DeleteEType unregisters the encryption type ID so that GetEType no longer resolves it. Deleting an ID that is not
// registered is a no-op. This is the mechanism by which an application restricts itself to a set of encryption types
// it considers acceptable.
//
// ASVS v5.0.0-9.1.2, v5.0.0-11.2.2: The allowlist of algorithms can be narrowed, for example to those of RFC 8009 only.
func DeleteEType(id int32) {
	muRegistryEType.Lock()
	defer muRegistryEType.Unlock()

	delete(registryEType, id)
}

// ETypeIDs returns the encryption type IDs currently registered, in ascending order.
func ETypeIDs() (ids []int32) {
	muRegistryEType.RLock()
	defer muRegistryEType.RUnlock()

	return sortedKeys(registryEType)
}

// GetEType returns an instances of the required etype struct for the etype ID.
//
// ASVS v5.0.0-9.1.2: Only algorithms on the allowlist resolve, and there is no null or none algorithm.
func GetEType(id int32) (e etype.EType, err error) {
	muRegistryEType.RLock()
	defer muRegistryEType.RUnlock()

	var ok bool

	if e, ok = registryEType[id]; !ok {
		return nil, fmt.Errorf("unknown or unsupported EType: %d", id)
	}

	return e, nil
}

// AddChecksumEType registers an etype.EType implementation against a checksum type ID, replacing any implementation
// previously registered against that ID.
//
// The checksum type ID 0 is reserved by RFC 3961 and cannot be registered.
//
// The same concurrency requirements as AddEType apply to the registered value.
//
// ASVS v5.0.0-11.2.2: Crypto agility. Checksum algorithms can be added or replaced at runtime.
func AddChecksumEType(id int32, e etype.EType) (err error) {
	if e == nil {
		return errors.New("no EType provided")
	}

	if id == chksumtypeIDReserved {
		return fmt.Errorf("cannot register reserved checksum type: %d", id)
	}

	muRegistryChecksumEType.Lock()
	defer muRegistryChecksumEType.Unlock()

	registryChecksumEType[id] = e

	return nil
}

// DeleteChecksumEType unregisters the checksum type ID so that GetChecksumEType no longer resolves it. Deleting an ID that
// is not registered is a no-op.
//
// ASVS v5.0.0-9.1.2, v5.0.0-11.2.2: The allowlist of checksum algorithms can be narrowed.
func DeleteChecksumEType(id int32) {
	muRegistryChecksumEType.Lock()
	defer muRegistryChecksumEType.Unlock()

	delete(registryChecksumEType, id)
}

// ChecksumETypeIDs returns the checksum type IDs currently registered, in ascending order.
func ChecksumETypeIDs() (ids []int32) {
	muRegistryChecksumEType.RLock()
	defer muRegistryChecksumEType.RUnlock()

	return sortedKeys(registryChecksumEType)
}

// GetChecksumEType returns an instances of the required etype struct for the checksum ID.
//
// ASVS v5.0.0-9.1.2: Only keyed checksum algorithms on the allowlist resolve. Unkeyed ones such as CRC32 and RSA-MD5
// are not implemented.
func GetChecksumEType(id int32) (e etype.EType, err error) {
	muRegistryChecksumEType.RLock()
	defer muRegistryChecksumEType.RUnlock()

	var ok bool

	if e, ok = registryChecksumEType[id]; !ok {
		return nil, fmt.Errorf("unknown or unsupported checksum type: %d", id)
	}

	return e, nil
}

// RegisterDeprecatedRC4HMAC registers rc4-hmac and its kerb-checksum-hmac-md5 checksum type, neither of which is
// registered by default. RFC 8429 deprecates rc4-hmac and it should not be used, however some Active Directory
// deployments still require it. Call this during application start up if such a deployment must be supported.
//
// Messages of a GSS-API context are only encrypted with it if the context has mutual authentication, see
// gssapi.AllowSharedKeystream, and are never only signed with it, see gssapi.AllowReplayableIntegrity.
//
// MISS ASVS v5.0.0-11.2.3, v5.0.0-11.3.2, v5.0.0-11.4.1, v5.0.0-11.4.4: RC4, HMAC-MD5 and unsalted MD4 keys are
// disallowed. An application that calls this no longer meets these requirements. It is never called by the library.
func RegisterDeprecatedRC4HMAC() {
	e := &RC4HMAC{}

	_ = AddEType(etypeID.RC4_HMAC, e)
	_ = AddChecksumEType(chksumtype.KERB_CHECKSUM_HMAC_MD5, e)
}

// RegisterDeprecatedDes3CbcSha1Kd registers des3-cbc-sha1-kd and its hmac-sha1-des3-kd checksum type, neither of which
// is registered by default. RFC 8429 deprecates des3-cbc-sha1-kd and it should not be used. Call this during
// application start up if a realm that still requires it must be supported.
//
// MISS ASVS v5.0.0-11.2.3, v5.0.0-11.3.2, v5.0.0-11.4.4: Triple DES is disallowed and has 112 bits of security, and its
// keys are derived without stretching. An application that calls this no longer meets these requirements. It is never
// called by the library.
func RegisterDeprecatedDes3CbcSha1Kd() {
	e := &Des3CbcSha1Kd{}

	_ = AddEType(etypeID.DES3_CBC_SHA1_KD, e)
	_ = AddChecksumEType(chksumtype.HMAC_SHA1_DES3_KD, e)
}

func sortedKeys(registry map[int32]etype.EType) (ids []int32) {
	ids = make([]int32, 0, len(registry))

	for id := range registry {
		ids = append(ids, id)
	}

	slices.Sort(ids)

	return ids
}

// Encryption type and checksum type ID 0 is reserved by RFC 3961 and must never resolve to an implementation.
const (
	etypeIDReserved      int32 = 0
	chksumtypeIDReserved int32 = 0
)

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
