// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package rfc8009 provides encryption and checksum methods as specified in RFC 8009.
package rfc8009

import (
	"crypto/aes"
	"crypto/hmac"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/go-krb5/x/aescts"

	"github.com/go-krb5/krb5/crypto/common"
	"github.com/go-krb5/krb5/crypto/etype"
)

// EncryptData encrypts the data provided using methods specific to the etype provided as defined in RFC 8009.
func EncryptData(key, data []byte, e etype.EType) ([]byte, []byte, error) {
	if len(key) != e.GetKeyByteSize() {
		return []byte{}, []byte{}, fmt.Errorf("incorrect keysize: expected: %v actual: %v", e.GetKeyByteSize(), len(key))
	}

	ivz := make([]byte, aes.BlockSize)

	// ASVS v5.0.0-11.2.1: The AES-CBC beneath the ciphertext stealing is the implementation of the Go standard library.
	//
	// UNAVOIDABLE MISS ASVS v5.0.0-11.3.2: Only approved modes such as GCM should be used. AES-CBC with ciphertext
	// stealing is a legacy mode in ASVS, and Kerberos defines no encryption type with an AEAD mode.
	return aescts.Encrypt(key, ivz, data)
}

// EncryptMessage encrypts the message provided using the methods specific to the etype provided as defined in RFC 8009.
// The encrypted data is concatenated with its integrity hash to create an encrypted message.
//
// ASVS v5.0.0-11.3.3, v5.0.0-11.3.5: An approved MAC is computed over the ciphertext, in encrypt-then-MAC order.
func EncryptMessage(key, message []byte, usage uint32, e etype.EType) ([]byte, []byte, error) {
	if len(key) != e.GetKeyByteSize() {
		return []byte{}, []byte{}, fmt.Errorf("incorrect keysize: expected: %v actual: %v", e.GetKeyByteSize(), len(key))
	}

	c := make([]byte, e.GetConfounderByteSize())

	// ASVS v5.0.0-11.3.4, v5.0.0-11.5.1: The initial vector is all zeros, and these 128 random bits from a CSPRNG take
	// its place as the first block so that equal messages encrypt differently.
	_, err := rand.Read(c)
	if err != nil {
		return []byte{}, []byte{}, fmt.Errorf("could not generate random confounder: %w", err)
	}

	plainBytes := append(c, message...)

	// RFC 4120 Section 7.5.1 assigns no key usage number zero, and decryption derives unconditionally, so a
	// message encrypted without deriving could never be decrypted by this library.
	//
	// ASVS v5.0.0-2.2.1: A message that is not bound to a purpose is refused.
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

	ih, err := GetIntegityHash(ivz, b, key, usage, e)
	if err != nil {
		return iv, b, fmt.Errorf("error encrypting data: %w", err)
	}

	b = append(b, ih...)

	return iv, b, nil
}

// DecryptData decrypts the data provided using the methods specific to the etype provided as defined in RFC 8009.
func DecryptData(key, data []byte, e etype.EType) ([]byte, error) {
	if len(key) != e.GetKeyByteSize() {
		return []byte{}, fmt.Errorf("incorrect keysize: expected: %v actual: %v", e.GetKeyByteSize(), len(key))
	}

	ivz := make([]byte, aes.BlockSize)

	return aescts.Decrypt(key, ivz, data)
}

// DecryptMessage decrypts the message provided using the methods specific to the etype provided as defined in RFC 8009.
// The integrity of the message is also verified.
func DecryptMessage(key, ciphertext []byte, usage uint32, e etype.EType) ([]byte, error) {
	// An encrypted message is a confounder and the message, encrypted, followed by the integrity hash. Anything
	// shorter than a confounder plus a hash cannot be one, and slicing the hash off it would index out of range.
	// The length is chosen by whoever encoded the message, so this has to be a returned error rather than a panic.
	//
	// ASVS v5.0.0-1.4.1, v5.0.0-1.4.2: The length of the untrusted ciphertext is checked before it is sliced.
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
	// ASVS v5.0.0-11.2.5, v5.0.0-11.3.3: A message whose integrity doesn't verify is refused, and its plaintext is not
	// returned. Ciphertext stealing has no padding, so there is no padding oracle.
	if !e.VerifyIntegrity(key, ciphertext, b, usage) {
		return nil, errors.New("integrity verification failed")
	}
	// Remove the confounder bytes.
	return b[e.GetConfounderByteSize():], nil
}

// GetIntegityHash returns a keyed integrity hash of the bytes provided as defined in RFC 8009.
//
// ASVS v5.0.0-11.3.5: The MAC is over the initial vector and the ciphertext, which is encrypt-then-MAC.
func GetIntegityHash(iv, c, key []byte, usage uint32, e etype.EType) ([]byte, error) {
	// Generate and append integrity hash
	// Rather than calculating the hash over the confounder and plaintext
	// it is calculated over the iv concatenated with the AES cipher output.
	ib := append(iv, c...)
	return common.GetIntegrityHash(ib, key, usage, e)
}

// VerifyIntegrity verifies the integrity of ciphertext bytes ct.
//
// A ct too short to carry an integrity hash fails verification rather than indexing past its end.
//
// ASVS v5.0.0-16.5.3: An integrity hash that is missing or cannot be computed fails verification.
func VerifyIntegrity(key, ct []byte, usage uint32, etype etype.EType) bool {
	if len(ct) < etype.GetHMACBitLength()/8 {
		return false
	}

	h := make([]byte, etype.GetHMACBitLength()/8)
	copy(h, ct[len(ct)-etype.GetHMACBitLength()/8:])
	ivz := make([]byte, etype.GetConfounderByteSize())
	ib := append(ivz, ct[:len(ct)-(etype.GetHMACBitLength()/8)]...)
	expectedMAC, _ := common.GetIntegrityHash(ib, key, usage, etype)

	// ASVS v5.0.0-11.2.4: MACs are compared in constant time.
	return hmac.Equal(h, expectedMAC)
}
