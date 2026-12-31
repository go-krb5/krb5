// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package rfc8009

import (
	"crypto/aes"
	"crypto/hmac"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"

	"github.com/go-krb5/x/aescts"

	"github.com/go-krb5/krb5/crypto/common"
	"github.com/go-krb5/krb5/crypto/etype"
)

// EncryptData encrypts the data provided using methods specific to the etype provided as defined in RFC 8009.
func EncryptData(key, data []byte, e etype.EType) ([]byte, []byte, error) {
	// RFC8009 §2 (INFO / FULL): any octet string of the right length is a key.
	if len(key) != e.GetKeyByteSize() {
		return []byte{}, []byte{}, fmt.Errorf("incorrect keysize: expected: %v actual: %v", e.GetKeyByteSize(), len(key))
	}

	// RFC8009 §5 (INFO / FULL): the initial cipher state is zero.
	ivz := make([]byte, aes.BlockSize)

	// ASVS v5.0.0-11.2.1 (L2 / PARTIAL): AES-CBC is that of the Go standard library, but the ciphertext stealing around
	// it is written by this project, in the module go-krb5/x.
	// ASVS v5.0.0-11.2.4 (L3 / PARTIAL): AES of the Go standard library is only constant-time on processors with
	// instructions for it.
	// RFC8009 §5 (INFO / FULL): this is CBC with ciphertext stealing. The new cipher state is the block before the last
	// one, or the only one.
	return aescts.Encrypt(key, ivz, data)
}

// EncryptMessage encrypts the message provided using the methods specific to the etype provided as defined in RFC 8009.
// The encrypted data is concatenated with its integrity hash to create an encrypted message.
//
// ASVS v5.0.0-11.3.3 (L2 / FULL): a MAC is added to the ciphertext, with HMAC-SHA256 or HMAC-SHA384.
func EncryptMessage(key, message []byte, usage uint32, e etype.EType) ([]byte, []byte, error) {
	if len(key) != e.GetKeyByteSize() {
		return []byte{}, []byte{}, fmt.Errorf("incorrect keysize: expected: %v actual: %v", e.GetKeyByteSize(), len(key))
	}

	c := make([]byte, e.GetConfounderByteSize())

	// ASVS v5.0.0-11.3.4 (L3 / FULL): the initial vector is all zeros, and the random first block takes its place, so
	// that equal messages encrypt differently.
	// ASVS v5.0.0-11.5.1 (L2 / FULL): the first block has 128 bits from crypto/rand.
	// RFC8009 §5 (INFO / FULL): the confounder has 128 random bits.
	// RFC8009 §8 (INFO / FULL): the random numbers are those of the operating system.
	_, err := rand.Read(c)
	if err != nil {
		return []byte{}, []byte{}, fmt.Errorf("could not generate random confounder: %w", err)
	}

	plainBytes := slices.Concat(c, message)

	// RFC 4120 Section 7.5.1 assigns no key usage number zero, and decryption derives unconditionally, so a
	// message encrypted without deriving could never be decrypted by this library.
	//
	// ASVS v5.0.0-2.2.1 (L1 / FULL): a message whose key wouldn't be bound to a purpose is refused.
	// RFC3961 §2 (MUST / FULL): key usage zero is refused.
	if usage == 0 {
		return []byte{}, []byte{}, errors.New("key usage 0 is not assigned by RFC 4120 section 7.5.1")
	}

	k, err := e.DeriveKey(key, common.GetUsageKe(usage))
	if err != nil {
		return []byte{}, []byte{}, fmt.Errorf("error deriving key for encryption: %w", err)
	}

	// Encrypt the data.
	iv, b, err := e.EncryptData(k, plainBytes)
	if err != nil {
		return iv, b, fmt.Errorf("error encrypting data: %w", err)
	}

	ivz := make([]byte, e.GetConfounderByteSize())

	ih, err := GetIntegrityHash(ivz, b, key, usage, e)
	if err != nil {
		return iv, b, fmt.Errorf("error encrypting data: %w", err)
	}

	// RFC8009 §5 (INFO / FULL): the ciphertext is the encrypted confounder and message, and then the HMAC of the cipher
	// state and what was encrypted.
	b = append(b, ih...)

	return iv, b, nil
}

// DecryptData decrypts the data provided using the methods specific to the etype provided as defined in RFC 8009.
func DecryptData(key, data []byte, e etype.EType) ([]byte, error) {
	if len(key) != e.GetKeyByteSize() {
		return []byte{}, fmt.Errorf("incorrect keysize: expected: %v actual: %v", e.GetKeyByteSize(), len(key))
	}

	ivz := make([]byte, aes.BlockSize)

	// RFC8009 §5 (INFO / PARTIAL): the ciphertext stealing is undone, but the new cipher state is not returned.
	return aescts.Decrypt(key, ivz, data)
}

// DecryptMessage decrypts the message provided using the methods specific to the etype provided as defined in RFC 8009.
// The integrity of the message is also verified.
func DecryptMessage(key, ciphertext []byte, usage uint32, e etype.EType) ([]byte, error) {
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
		return nil, err
	}
	// Verify checksum.
	//
	// ASVS v5.0.0-11.2.5 (L3 / FULL): no plaintext is returned with the error. Ciphertext stealing has no padding, so
	// there is no padding oracle.
	// ASVS v5.0.0-11.3.3 (L2 / FULL): the plaintext is only returned after the MAC has been verified.
	// RFC3961 §3 (MUST / FULL): a message whose integrity is not intact gives an error and no plaintext.
	// RFC8009 §5 (INFO / PARTIAL): the HMAC is of the ciphertext and should be verified before decrypting. It is
	// verified after, but the plaintext is not returned if it is wrong.
	if !e.VerifyIntegrity(key, ciphertext, b, usage) {
		return nil, errors.New("integrity verification failed")
	}
	// Remove the confounder bytes.
	return b[e.GetConfounderByteSize():], nil
}

// GetIntegrityHash returns a keyed integrity hash of the bytes provided as defined in RFC 8009.
//
// ASVS v5.0.0-11.3.5 (L3 / FULL): the MAC is over the initial vector and the ciphertext.
func GetIntegrityHash(iv, c, key []byte, usage uint32, e etype.EType) ([]byte, error) {
	// Generate and append integrity hash
	// Rather than calculating the hash over the confounder and plaintext
	// it is calculated over the iv concatenated with the AES cipher output.
	//
	// RFC8009 §5 (INFO / FULL): the HMAC is over the cipher state and the output of AES.
	ib := slices.Concat(iv, c)

	return common.GetIntegrityHash(ib, key, usage, e)
}

// VerifyIntegrity verifies the integrity of ciphertext bytes ct.
//
// A ct too short to carry an integrity hash fails verification rather than indexing past its end.
//
// ASVS v5.0.0-16.5.3 (L2 / FULL): an integrity hash that is missing or cannot be computed fails the verification.
func VerifyIntegrity(key, ct []byte, usage uint32, etype etype.EType) bool {
	if len(ct) < etype.GetHMACBitLength()/8 {
		return false
	}

	h := make([]byte, etype.GetHMACBitLength()/8)
	copy(h, ct[len(ct)-etype.GetHMACBitLength()/8:])
	ivz := make([]byte, etype.GetConfounderByteSize())
	ib := slices.Concat(ivz, ct[:len(ct)-(etype.GetHMACBitLength()/8)])
	expectedMAC, _ := common.GetIntegrityHash(ib, key, usage, etype)

	// ASVS v5.0.0-11.2.4 (L3 / FULL): the MACs are compared in constant time.
	return hmac.Equal(h, expectedMAC)
}
