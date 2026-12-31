// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"crypto/hmac"
	"crypto/md5" //nolint:gosec // G501: RFC 4757 defines the encryption type with it.
	"hash"

	"github.com/go-krb5/krb5/crypto/rfc3961"
	"github.com/go-krb5/krb5/crypto/rfc4757"
	"github.com/go-krb5/krb5/iana/chksumtype"
	"github.com/go-krb5/krb5/iana/etypeID"
)

// RC4HMAC implements Kerberos encryption type rc4-hmac.
//
// ASVS v5.0.0-11.2.3 (L2 / NONE): known biases of RC4 leave it with less than 128 bits of security. RFC 4757 fixes it,
// and the type is only used after RegisterDeprecatedRC4HMAC.
// ASVS v5.0.0-11.3.2 (L1 / NONE): RC4 is a disallowed cipher. RFC 4757 fixes it, and the type is only used after
// RegisterDeprecatedRC4HMAC.
// ASVS v5.0.0-11.3.5 (L3 / NONE): the MAC is over the plaintext, which RFC 4757 fixes.
type RC4HMAC struct {
}

// GetETypeID returns the EType ID number.
func (e RC4HMAC) GetETypeID() int32 {
	return etypeID.RC4_HMAC
}

// GetHashID returns the checksum type ID number.
func (e RC4HMAC) GetHashID() int32 {
	return chksumtype.KERB_CHECKSUM_HMAC_MD5
}

// GetKeyByteSize returns the number of bytes for key of this etype.
func (e RC4HMAC) GetKeyByteSize() int {
	return 16
}

// GetKeySeedBitLength returns the number of bits for the seed for key generation.
func (e RC4HMAC) GetKeySeedBitLength() int {
	return e.GetKeyByteSize() * 8
}

// GetHashFunc returns the hash function for this etype.
func (e RC4HMAC) GetHashFunc() func() hash.Hash {
	// ASVS v5.0.0-11.4.1 (L1 / NONE): MD5 is used for the MAC and to derive keys. RFC 4757 fixes it.
	return md5.New
}

// GetMessageBlockByteSize returns the block size for the etype's messages.
func (e RC4HMAC) GetMessageBlockByteSize() int {
	return 1
}

// GetDefaultStringToKeyParams returns the default key derivation parameters in string form.
func (e RC4HMAC) GetDefaultStringToKeyParams() string {
	return ""
}

// GetConfounderByteSize returns the byte count for confounder to be used during cryptographic operations.
func (e RC4HMAC) GetConfounderByteSize() int {
	return 8
}

// GetHMACBitLength returns the bit count size of the integrity hash.
func (e RC4HMAC) GetHMACBitLength() int {
	return md5.Size * 8
}

// GetCypherBlockBitLength returns the bit count size of the cypher block.
func (e RC4HMAC) GetCypherBlockBitLength() int {
	return 8
}

// StringToKey returns a key derived from the string provided.
func (e RC4HMAC) StringToKey(secret string, salt string, s2kparams string) ([]byte, error) {
	// ASVS v5.0.0-11.4.4 (L2 / NONE): the key is an MD4 hash of the password, with no salt or stretching. RFC 4757
	// fixes it.
	return rfc4757.StringToKey(secret)
}

// RandomToKey returns a key from the bytes provided, which for RC4 is the bytes themselves, as with other ciphers that take
// any key. RFC 6113 Appendix A has a test vector for it: https://www.rfc-editor.org/rfc/rfc6113#appendix-A
func (e RC4HMAC) RandomToKey(b []byte) []byte {
	return b
}

// EncryptData encrypts the data provided.
func (e RC4HMAC) EncryptData(key, data []byte) ([]byte, []byte, error) {
	b, err := rfc4757.EncryptData(key, data, e)
	return []byte{}, b, err
}

// EncryptMessage encrypts the message provided and concatenates it with the integrity hash to create an encrypted message.
func (e RC4HMAC) EncryptMessage(key, message []byte, usage uint32) ([]byte, []byte, error) {
	b, err := rfc4757.EncryptMessage(key, message, usage, false, e)
	return []byte{}, b, err
}

// DecryptData decrypts the data provided.
func (e RC4HMAC) DecryptData(key, data []byte) ([]byte, error) {
	return rfc4757.DecryptData(key, data, e)
}

// DecryptMessage decrypts the message provided and verifies the integrity of the message.
func (e RC4HMAC) DecryptMessage(key, ciphertext []byte, usage uint32) ([]byte, error) {
	return rfc4757.DecryptMessage(key, ciphertext, usage, false, e)
}

// DeriveKey derives a key from the protocol key based on the usage value.
func (e RC4HMAC) DeriveKey(protocolKey, usage []byte) ([]byte, error) {
	return rfc4757.HMAC(protocolKey, usage), nil
}

// DeriveRandom generates data needed for key generation.
func (e RC4HMAC) DeriveRandom(protocolKey, usage []byte) ([]byte, error) {
	return rfc3961.DeriveRandom(protocolKey, usage, e)
}

// VerifyIntegrity checks the integrity of the plaintext message.
func (e RC4HMAC) VerifyIntegrity(protocolKey, ct, pt []byte, usage uint32) bool {
	// RFC4757 §5 (INFO / NONE): the checksum is keyed with a key derived from the usage, but this takes the key given,
	// so that it is false for a valid message unless that is the derived key. DecryptMessage does not use this.
	return rfc4757.VerifyIntegrity(protocolKey, pt, ct, e)
}

// GetChecksumHash returns a keyed checksum hash of the bytes provided.
func (e RC4HMAC) GetChecksumHash(protocolKey, data []byte, usage uint32) ([]byte, error) {
	return rfc4757.Checksum(protocolKey, usage, data)
}

// VerifyChecksum compares the checksum of the message bytes is the same as the checksum provided.
func (e RC4HMAC) VerifyChecksum(protocolKey, data, chksum []byte, usage uint32) bool {
	checksum, err := rfc4757.Checksum(protocolKey, usage, data)
	if err != nil {
		return false
	}

	// ASVS v5.0.0-11.2.4 (L3 / FULL): MACs are compared in constant time.
	return hmac.Equal(checksum, chksum)
}
