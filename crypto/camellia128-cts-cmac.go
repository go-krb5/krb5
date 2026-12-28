// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"crypto/sha1" //nolint:gosec // G505: RFC 6803 has it in PBKDF2.
	"hash"

	"github.com/go-krb5/krb5/crypto/internal/camellia"
	"github.com/go-krb5/krb5/crypto/rfc6803"
	"github.com/go-krb5/krb5/crypto/rfc8009"
	"github.com/go-krb5/krb5/iana/chksumtype"
	"github.com/go-krb5/krb5/iana/etypeID"
)

// RFC https://datatracker.ietf.org/doc/html/rfc6803

// Camellia128CtsCmac implements Kerberos encryption type camellia128-cts-cmac.
//
// UNAVOIDABLE MISS ASVS v5.0.0-11.3.2, v5.0.0-11.3.5: Camellia isn't an approved cipher, CBC with ciphertext stealing is
// a legacy mode, and the MAC is over the plaintext. RegisterCamellia is needed to use it. RFC 6803 defines all of this.
type Camellia128CtsCmac struct {
}

// GetETypeID returns the EType ID number.
func (e Camellia128CtsCmac) GetETypeID() int32 {
	return etypeID.CAMELLIA128_CTS_CMAC
}

// GetHashID returns the checksum type ID number.
func (e Camellia128CtsCmac) GetHashID() int32 {
	return chksumtype.CMAC_CAMELLIA128
}

// GetKeyByteSize returns the number of bytes for key of this etype.
func (e Camellia128CtsCmac) GetKeyByteSize() int {
	// ASVS v5.0.0-11.2.3: The key has 128 bits, where at least 128 are needed.
	return 128 / 8
}

// GetKeySeedBitLength returns the number of bits for the seed for key generation.
func (e Camellia128CtsCmac) GetKeySeedBitLength() int {
	return e.GetKeyByteSize() * 8
}

// GetHashFunc returns the hash function for this etype, which only StringToKey uses. The integrity hashes and checksums
// have CMAC instead.
func (e Camellia128CtsCmac) GetHashFunc() func() hash.Hash {
	// UNAVOIDABLE MISS ASVS v5.0.0-11.4.1: SHA-1 is disallowed. RFC 6803 Section 4 has it in PBKDF2, for keys from
	// passwords.
	return sha1.New
}

// GetMessageBlockByteSize returns the block size for the etype's messages.
func (e Camellia128CtsCmac) GetMessageBlockByteSize() int {
	return 1
}

// GetDefaultStringToKeyParams returns the default key derivation parameters in string form.
func (e Camellia128CtsCmac) GetDefaultStringToKeyParams() string {
	// UNAVOIDABLE MISS ASVS v5.0.0-11.4.4: 32768 iterations of PBKDF2-HMAC-SHA1, where ASVS asks for 1,300,000. This is
	// the default of RFC 6803 Section 6, which the KDC can raise.
	return defaultS2Kparams32768
}

// GetConfounderByteSize returns the byte count for confounder to be used during cryptographic operations.
func (e Camellia128CtsCmac) GetConfounderByteSize() int {
	return camellia.BlockSize
}

// GetHMACBitLength returns the bit count size of the integrity hash.
func (e Camellia128CtsCmac) GetHMACBitLength() int {
	// ASVS v5.0.0-11.2.3, v5.0.0-11.4.3: A MAC of 128 bits has 128 bits of security.
	return 128
}

// GetCypherBlockBitLength returns the bit count size of the cypher block.
func (e Camellia128CtsCmac) GetCypherBlockBitLength() int {
	return camellia.BlockSize * 8
}

// StringToKey returns a key derived from the string provided.
func (e Camellia128CtsCmac) StringToKey(secret string, salt string, s2kparams string) ([]byte, error) {
	// ASVS v5.0.0-11.4.4: The KDC cannot ask for fewer iterations than the default.
	if err := checkIterationCount(e, s2kparams); err != nil {
		return nil, err
	}

	saltp := rfc8009.GetSaltP(salt, "camellia128-cts-cmac")

	return rfc6803.StringToKey(secret, saltp, s2kparams, e)
}

// RandomToKey returns a key from the bytes provided.
func (e Camellia128CtsCmac) RandomToKey(b []byte) []byte {
	return rfc6803.RandomToKey(b)
}

// EncryptData encrypts the data provided.
func (e Camellia128CtsCmac) EncryptData(key, data []byte) ([]byte, []byte, error) {
	return rfc6803.EncryptData(key, data, e)
}

// EncryptMessage encrypts the message provided and concatenates it with the integrity hash to create an encrypted message.
func (e Camellia128CtsCmac) EncryptMessage(key, message []byte, usage uint32) ([]byte, []byte, error) {
	return rfc6803.EncryptMessage(key, message, usage, e)
}

// DecryptData decrypts the data provided.
func (e Camellia128CtsCmac) DecryptData(key, data []byte) ([]byte, error) {
	return rfc6803.DecryptData(key, data, e)
}

// DecryptMessage decrypts the message provided and verifies the integrity of the message.
func (e Camellia128CtsCmac) DecryptMessage(key, ciphertext []byte, usage uint32) ([]byte, error) {
	return rfc6803.DecryptMessage(key, ciphertext, usage, e)
}

// DeriveKey derives a key from the protocol key based on the usage value.
func (e Camellia128CtsCmac) DeriveKey(protocolKey, usage []byte) ([]byte, error) {
	return rfc6803.DeriveKey(protocolKey, usage, e)
}

// DeriveRandom is the pseudo-random function of this etype.
func (e Camellia128CtsCmac) DeriveRandom(protocolKey, usage []byte) ([]byte, error) {
	return rfc6803.DeriveRandom(protocolKey, usage, e)
}

// VerifyIntegrity checks the integrity of the ciphertext message.
func (e Camellia128CtsCmac) VerifyIntegrity(protocolKey, ct, pt []byte, usage uint32) bool {
	return rfc6803.VerifyIntegrity(protocolKey, ct, pt, usage, e)
}

// GetChecksumHash returns a keyed checksum hash of the bytes provided.
func (e Camellia128CtsCmac) GetChecksumHash(protocolKey, data []byte, usage uint32) ([]byte, error) {
	return rfc6803.GetChecksumHash(protocolKey, data, usage, e)
}

// VerifyChecksum compares the checksum of the message bytes is the same as the checksum provided.
func (e Camellia128CtsCmac) VerifyChecksum(protocolKey, data, chksum []byte, usage uint32) bool {
	return rfc6803.VerifyChecksum(protocolKey, data, chksum, usage, e)
}
