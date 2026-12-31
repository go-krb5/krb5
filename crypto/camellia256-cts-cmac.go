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

// Camellia256CtsCmac implements Kerberos encryption type camellia256-cts-cmac.
//
// ASVS v5.0.0-11.3.2 (L1 / NONE): Camellia isn't on the list of approved ciphers, and CBC mode is legacy. RFC 6803
// fixes both, and the type is only used after RegisterCamellia.
// ASVS v5.0.0-11.3.5 (L3 / NONE): the MAC is over the plaintext, which RFC 6803 fixes.
// RFC6803 §6 (INFO / FULL): the methods have the parameters that are listed there.
type Camellia256CtsCmac struct {
}

// GetETypeID returns the EType ID number.
func (e Camellia256CtsCmac) GetETypeID() int32 {
	return etypeID.CAMELLIA256_CTS_CMAC
}

// GetHashID returns the checksum type ID number.
func (e Camellia256CtsCmac) GetHashID() int32 {
	return chksumtype.CMAC_CAMELLIA256
}

// GetKeyByteSize returns the number of bytes for key of this etype.
func (e Camellia256CtsCmac) GetKeyByteSize() int {
	// ASVS v5.0.0-11.2.3 (L2 / FULL): the key has 256 bits.
	return 256 / 8
}

// GetKeySeedBitLength returns the number of bits for the seed for key generation.
func (e Camellia256CtsCmac) GetKeySeedBitLength() int {
	return e.GetKeyByteSize() * 8
}

// GetHashFunc returns the hash function for this etype, which only StringToKey uses. The integrity hashes and checksums
// have CMAC instead.
func (e Camellia256CtsCmac) GetHashFunc() func() hash.Hash {
	// ASVS v5.0.0-11.4.1 (L1 / NONE): SHA-1 isn't approved to derive keys. RFC 6803 fixes it for PBKDF2.
	return sha1.New
}

// GetMessageBlockByteSize returns the block size for the etype's messages.
func (e Camellia256CtsCmac) GetMessageBlockByteSize() int {
	return 1
}

// GetDefaultStringToKeyParams returns the default key derivation parameters in string form.
func (e Camellia256CtsCmac) GetDefaultStringToKeyParams() string {
	// ASVS v5.0.0-11.4.4 (L2 / NONE): the default is 32768 iterations of PBKDF2-HMAC-SHA1, where ASVS has 1,300,000 for
	// legacy use. RFC 6803 fixes the default, which the KDC can raise.
	// RFC6803 §4 (INFO / FULL): 32768 iterations are the default.
	return defaultS2Kparams32768
}

// GetConfounderByteSize returns the byte count for confounder to be used during cryptographic operations.
func (e Camellia256CtsCmac) GetConfounderByteSize() int {
	return camellia.BlockSize
}

// GetHMACBitLength returns the bit count size of the integrity hash.
func (e Camellia256CtsCmac) GetHMACBitLength() int {
	// ASVS v5.0.0-11.2.3 (L2 / FULL): the MAC has 128 bits.
	// ASVS v5.0.0-11.4.3 (L2 / FULL): 128 bits are enough to resist a second preimage.
	// RFC6803 §5 (INFO / FULL): the output of CMAC is not truncated.
	return 128
}

// GetCypherBlockBitLength returns the bit count size of the cypher block.
func (e Camellia256CtsCmac) GetCypherBlockBitLength() int {
	return camellia.BlockSize * 8
}

// StringToKey returns a key derived from the string provided.
func (e Camellia256CtsCmac) StringToKey(secret string, salt string, s2kparams string) ([]byte, error) {
	if err := checkIterationCount(e, s2kparams); err != nil {
		return nil, err
	}

	// RFC6803 §4 (INFO / FULL): the name of the encryption type is put in front of the salt.
	saltp := rfc8009.GetSaltP(salt, "camellia256-cts-cmac")

	return rfc6803.StringToKey(secret, saltp, s2kparams, e)
}

// RandomToKey returns a key from the bytes provided.
func (e Camellia256CtsCmac) RandomToKey(b []byte) []byte {
	return rfc6803.RandomToKey(b)
}

// EncryptData encrypts the data provided.
func (e Camellia256CtsCmac) EncryptData(key, data []byte) ([]byte, []byte, error) {
	return rfc6803.EncryptData(key, data, e)
}

// EncryptMessage encrypts the message provided and concatenates it with the integrity hash to create an encrypted message.
func (e Camellia256CtsCmac) EncryptMessage(key, message []byte, usage uint32) ([]byte, []byte, error) {
	return rfc6803.EncryptMessage(key, message, usage, e)
}

// DecryptData decrypts the data provided.
func (e Camellia256CtsCmac) DecryptData(key, data []byte) ([]byte, error) {
	return rfc6803.DecryptData(key, data, e)
}

// DecryptMessage decrypts the message provided and verifies the integrity of the message.
func (e Camellia256CtsCmac) DecryptMessage(key, ciphertext []byte, usage uint32) ([]byte, error) {
	return rfc6803.DecryptMessage(key, ciphertext, usage, e)
}

// DeriveKey derives a key from the protocol key based on the usage value.
func (e Camellia256CtsCmac) DeriveKey(protocolKey, usage []byte) ([]byte, error) {
	return rfc6803.DeriveKey(protocolKey, usage, e)
}

// DeriveRandom is the pseudo-random function of this etype.
func (e Camellia256CtsCmac) DeriveRandom(protocolKey, usage []byte) ([]byte, error) {
	return rfc6803.DeriveRandom(protocolKey, usage, e)
}

// VerifyIntegrity checks the integrity of the ciphertext message.
func (e Camellia256CtsCmac) VerifyIntegrity(protocolKey, ct, pt []byte, usage uint32) bool {
	return rfc6803.VerifyIntegrity(protocolKey, ct, pt, usage, e)
}

// GetChecksumHash returns a keyed checksum hash of the bytes provided.
func (e Camellia256CtsCmac) GetChecksumHash(protocolKey, data []byte, usage uint32) ([]byte, error) {
	return rfc6803.GetChecksumHash(protocolKey, data, usage, e)
}

// VerifyChecksum compares the checksum of the message bytes is the same as the checksum provided.
func (e Camellia256CtsCmac) VerifyChecksum(protocolKey, data, chksum []byte, usage uint32) bool {
	return rfc6803.VerifyChecksum(protocolKey, data, chksum, usage, e)
}
