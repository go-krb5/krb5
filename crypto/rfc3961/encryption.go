// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package rfc3961

import (
	"crypto/cipher"
	"crypto/des" //nolint:gosec // G502: RFC 3961 defines the encryption type with it.
	"crypto/hmac"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"

	"github.com/go-krb5/krb5/crypto/common"
	"github.com/go-krb5/krb5/crypto/etype"
)

// DES3EncryptData encrypts the data provided using DES3 and methods specific to the etype provided.
//
// ASVS v5.0.0-11.2.3 (L2 / NONE): triple DES has 112 bits of security, which RFC 3961 fixes. It is only used after
// RegisterDeprecatedDes3CbcSha1Kd.
// ASVS v5.0.0-11.3.2 (L1 / NONE): triple DES is a disallowed cipher, which RFC 3961 fixes. It is only used after
// RegisterDeprecatedDes3CbcSha1Kd.
func DES3EncryptData(key, data []byte, e etype.EType) ([]byte, []byte, error) {
	if len(key) != e.GetKeyByteSize() {
		return nil, nil, fmt.Errorf("incorrect keysize: expected: %v actual: %v", e.GetKeyByteSize(), len(key))
	}

	data, _ = common.ZeroPad(data, e.GetMessageBlockByteSize())

	// ASVS v5.0.0-11.2.1 (L2 / FULL): the cipher is that of the Go standard library.
	block, err := des.NewTripleDESCipher(key) //nolint:gosec // G405: see the import.
	if err != nil {
		return nil, nil, fmt.Errorf("error creating cipher: %w", err)
	}

	// RFC 3961: initial cipher state      All bits zero.
	//
	// RFC3961 §5.3 (INFO / FULL): the initial cipher state is zero.
	ivz := make([]byte, des.BlockSize)

	ct := make([]byte, len(data))
	mode := cipher.NewCBCEncrypter(block, ivz) //nolint:gosec // G407: RFC 3961 has an IV of zero, and a confounder.
	mode.CryptBlocks(ct, data)

	if len(ct) < e.GetMessageBlockByteSize() {
		return nil, nil, fmt.Errorf("ciphertext too short: %v bytes", len(ct))
	}

	// RFC3961 §5.3 (INFO / FULL): the last block is the new cipher state.
	return ct[len(ct)-e.GetMessageBlockByteSize():], ct, nil
}

// DES3EncryptMessage encrypts the message provided using DES3 and methods specific to the etype provided.
// The encrypted data is concatenated with its integrity hash to create an encrypted message.
//
// ASVS v5.0.0-11.3.3 (L2 / FULL): a MAC is added to the ciphertext.
// ASVS v5.0.0-11.3.5 (L3 / NONE): the MAC is over the plaintext, which RFC 3961 fixes.
func DES3EncryptMessage(key, message []byte, usage uint32, e etype.EType) ([]byte, []byte, error) {
	c := make([]byte, e.GetConfounderByteSize())

	// ASVS v5.0.0-11.3.4 (L3 / FULL): the initial vector is all zeros, and the random first block takes its place, so
	// that equal messages encrypt differently.
	// ASVS v5.0.0-11.5.1 (L2 / PARTIAL): the first block is from crypto/rand, but only has 64 bits, the block size of
	// triple DES.
	// RFC3961 §3 (SHOULD / FULL): a random confounder makes equal messages encrypt differently.
	// RFC3961 §6.3 (MUST / FULL): the confounder has eight random octets.
	_, err := rand.Read(c)
	if err != nil {
		return []byte{}, []byte{}, fmt.Errorf("could not generate random confounder: %w", err)
	}

	plainBytes := slices.Concat(c, message)

	// RFC3961 §6.3 (MUST / FULL): the plaintext is padded with zeros to a multiple of eight octets.
	plainBytes, _ = common.ZeroPad(plainBytes, e.GetMessageBlockByteSize())

	// RFC 4120 Section 7.5.1 assigns no key usage number zero, and decryption derives unconditionally, so a
	// message encrypted without deriving could never be decrypted by this library.
	//
	// RFC3961 §2 (MUST / FULL): key usage zero is refused.
	if usage == 0 {
		return []byte{}, []byte{}, errors.New("key usage 0 is not assigned by RFC 4120 section 7.5.1")
	}

	k, err := e.DeriveKey(key, common.GetUsageKe(usage))
	if err != nil {
		return []byte{}, []byte{}, fmt.Errorf("error deriving key for encryption: %w", err)
	}

	iv, b, err := e.EncryptData(k, plainBytes)
	if err != nil {
		return iv, b, fmt.Errorf("error encrypting data: %w", err)
	}

	// Generate and append integrity hash.
	ih, err := common.GetIntegrityHash(plainBytes, key, usage, e)
	if err != nil {
		return iv, b, fmt.Errorf("error encrypting data: %w", err)
	}

	// RFC3961 §5.3 (INFO / FULL): the ciphertext is the encrypted confounder, message and padding, and then their HMAC
	// with Ki.
	b = append(b, ih...)

	return iv, b, nil
}

// DES3DecryptData decrypts the data provided using DES3 and methods specific to the etype provided.
func DES3DecryptData(key, data []byte, e etype.EType) ([]byte, error) {
	if len(key) != e.GetKeyByteSize() {
		return []byte{}, fmt.Errorf("incorrect keysize: expected: %v actual: %v", e.GetKeyByteSize(), len(key))
	}

	// ASVS v5.0.0-1.4.1 (L2 / FULL): the length of the ciphertext is checked before it is decrypted, as CryptBlocks
	// panics on a partial block.
	if len(data) < des.BlockSize || len(data)%des.BlockSize != 0 {
		return []byte{}, errors.New("ciphertext is not a multiple of the block size")
	}

	block, err := des.NewTripleDESCipher(key) //nolint:gosec // G405: see the import.
	if err != nil {
		return []byte{}, fmt.Errorf("error creating cipher: %w", err)
	}

	pt := make([]byte, len(data))
	ivz := make([]byte, des.BlockSize)
	mode := cipher.NewCBCDecrypter(block, ivz)
	mode.CryptBlocks(pt, data)

	return pt, nil
}

// DES3DecryptMessage decrypts the message provided using DES3 and methods specific to the etype provided.
// The integrity of the message is also verified.
func DES3DecryptMessage(key, ciphertext []byte, usage uint32, e etype.EType) ([]byte, error) {
	// An encrypted message is a confounder and the message, encrypted, followed by the integrity hash. Anything
	// shorter than a confounder plus a hash cannot be one, and slicing the hash off it would index out of range.
	// The length is chosen by whoever encoded the message, so this has to be a returned error rather than a panic.
	//
	// ASVS v5.0.0-1.4.1 (L2 / FULL): the length of the ciphertext is checked before it is sliced.
	// ASVS v5.0.0-1.4.2 (L2 / FULL): what is left without the MAC cannot have a negative length.
	if min := e.GetConfounderByteSize() + e.GetHMACBitLength()/8; len(ciphertext) < min {
		return nil, fmt.Errorf("ciphertext is too short to be an encrypted message: %d bytes, need at least %d", len(ciphertext), min)
	}

	// Derive the key.
	k, err := e.DeriveKey(key, common.GetUsageKe(usage))
	if err != nil {
		return nil, fmt.Errorf("error deriving key: %w", err)
	}
	// Strip off the checksum from the end.
	b, err := e.DecryptData(k, ciphertext[:len(ciphertext)-e.GetHMACBitLength()/8])
	if err != nil {
		return nil, fmt.Errorf("error decrypting: %w", err)
	}
	// Verify checksum.
	//
	// ASVS v5.0.0-11.2.5 (L3 / FULL): one error is returned whatever part of the message was changed, and no plaintext
	// with it.
	// ASVS v5.0.0-11.3.3 (L2 / FULL): the plaintext is only returned after the MAC over it has been verified.
	// RFC3961 §3 (MUST / FULL): a message whose integrity is not intact gives an error and no plaintext.
	// RFC3961 §5.3 (INFO / FULL): the HMAC of the decrypted confounder, message and padding is verified.
	if !e.VerifyIntegrity(key, ciphertext, b, usage) {
		return nil, errors.New("error decrypting: integrity verification failed")
	}
	// Remove the confounder bytes.
	return b[e.GetConfounderByteSize():], nil
}

// VerifyIntegrity verifies the integrity of ciphertext bytes ct.
//
// A ct too short to carry an integrity hash fails verification rather than indexing past its end.
//
// ASVS v5.0.0-16.5.3 (L2 / FULL): an integrity hash that is missing or cannot be computed fails the verification.
func VerifyIntegrity(key, ct, pt []byte, usage uint32, etype etype.EType) bool {
	if len(ct) < etype.GetHMACBitLength()/8 {
		return false
	}

	h := make([]byte, etype.GetHMACBitLength()/8)
	copy(h, ct[len(ct)-etype.GetHMACBitLength()/8:])
	expectedMAC, _ := common.GetIntegrityHash(pt, key, usage, etype)

	// ASVS v5.0.0-11.2.4 (L3 / FULL): the MACs are compared in constant time.
	// RFC3961 §5.3 (INFO / FULL): the HMAC with Ki is computed again and compared.
	return hmac.Equal(h, expectedMAC)
}
