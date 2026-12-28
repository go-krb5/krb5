// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"errors"
	"fmt"
	"slices"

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

// RegisterCamellia registers camellia128-cts-cmac and camellia256-cts-cmac of RFC 6803, and their cmac-camellia128 and
// cmac-camellia256 checksum types, none of which are registered by default. Call this during application start up, before
// the configuration is loaded, if a realm uses them.
//
// They are not deprecated, but RFC 6803 Section 8 advises against moving to them only because they are newer than AES.
// They are also slower, since Camellia has no support in hardware here and is implemented without tables so that the
// timing of the cache doesn't leak keys: https://www.rfc-editor.org/rfc/rfc6803#section-8
//
// MISS ASVS v5.0.0-11.3.2, v5.0.0-11.3.5, v5.0.0-11.4.1: Camellia isn't an approved cipher, its MAC is over the plaintext,
// and keys are derived from passwords with SHA-1. An application that calls this no longer meets these requirements. It
// is never called by the library.
func RegisterCamellia() {
	e128, e256 := &Camellia128CtsCmac{}, &Camellia256CtsCmac{}

	_ = AddEType(etypeID.CAMELLIA128_CTS_CMAC, e128)
	_ = AddEType(etypeID.CAMELLIA256_CTS_CMAC, e256)
	_ = AddChecksumEType(chksumtype.CMAC_CAMELLIA128, e128)
	_ = AddChecksumEType(chksumtype.CMAC_CAMELLIA256, e256)
}

func sortedKeys(registry map[int32]etype.EType) (ids []int32) {
	ids = make([]int32, 0, len(registry))

	for id := range registry {
		ids = append(ids, id)
	}

	slices.Sort(ids)

	return ids
}
