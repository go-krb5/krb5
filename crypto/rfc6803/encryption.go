// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package rfc6803

import (
	"crypto/hmac"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"

	"github.com/go-krb5/krb5/crypto/common"
	"github.com/go-krb5/krb5/crypto/etype"
	"github.com/go-krb5/krb5/crypto/internal/camellia"
)

// EncryptData encrypts the data provided using methods specific to the etype provided as defined in RFC 6803.
func EncryptData(key, data []byte, e etype.EType) ([]byte, []byte, error) {
	if len(key) != e.GetKeyByteSize() {
		return []byte{}, []byte{}, fmt.Errorf("incorrect keysize: expected: %v actual: %v", e.GetKeyByteSize(), len(key))
	}

	b, err := camellia.NewCipher(key)
	if err != nil {
		return []byte{}, []byte{}, fmt.Errorf("error creating cipher: %w", err)
	}

	// UNAVOIDABLE MISS ASVS v5.0.0-11.3.2: Only approved ciphers and modes such as AES with GCM should be used. RFC 6803
	// defines Camellia in CBC mode with ciphertext stealing.
	return encryptCTS(b, data)
}

// EncryptMessage encrypts the message provided using the methods specific to the etype provided as defined in RFC 6803.
// The encrypted data is concatenated with its integrity hash to create an encrypted message.
//
// ASVS v5.0.0-11.3.3: The ciphertext is combined with a MAC to detect modification.
//
// UNAVOIDABLE MISS ASVS v5.0.0-11.3.5: The MAC should be over the ciphertext. RFC 6803 has it over the plaintext.
func EncryptMessage(key, message []byte, usage uint32, e etype.EType) ([]byte, []byte, error) {
	c := make([]byte, e.GetConfounderByteSize())

	// ASVS v5.0.0-11.3.4, v5.0.0-11.5.1: The initial vector is all zeros, and these 128 random bits from a CSPRNG take
	// its place as the first block so that equal messages encrypt differently.
	if _, err := rand.Read(c); err != nil {
		return []byte{}, []byte{}, fmt.Errorf("could not generate random confounder: %w", err)
	}

	// RFC 4120 Section 7.5.1 assigns no key usage number zero.
	//
	// ASVS v5.0.0-2.2.1: A message that is not bound to a purpose is refused.
	if usage == 0 {
		return []byte{}, []byte{}, errors.New("key usage 0 is not assigned by RFC 4120 section 7.5.1")
	}

	return encryptMessage(key, c, message, usage, e)
}

func encryptMessage(key, confounder, message []byte, usage uint32, e etype.EType) ([]byte, []byte, error) {
	plain := slices.Concat(confounder, message)

	k, err := e.DeriveKey(key, common.GetUsageKe(usage))
	if err != nil {
		return []byte{}, []byte{}, fmt.Errorf("error deriving key for encryption: %w", err)
	}

	iv, b, err := e.EncryptData(k, plain)
	if err != nil {
		return iv, b, fmt.Errorf("error encrypting data: %w", err)
	}

	ih, err := getMAC(key, common.GetUsageKi(usage), plain, e)
	if err != nil {
		return iv, b, fmt.Errorf("error encrypting data: %w", err)
	}

	return iv, append(b, ih...), nil
}

// DecryptData decrypts the data provided using the methods specific to the etype provided as defined in RFC 6803.
func DecryptData(key, data []byte, e etype.EType) ([]byte, error) {
	if len(key) != e.GetKeyByteSize() {
		return []byte{}, fmt.Errorf("incorrect keysize: expected: %v actual: %v", e.GetKeyByteSize(), len(key))
	}

	b, err := camellia.NewCipher(key)
	if err != nil {
		return []byte{}, fmt.Errorf("error creating cipher: %w", err)
	}

	return decryptCTS(b, data)
}

// DecryptMessage decrypts the message provided using the methods specific to the etype provided as defined in RFC 6803.
// The integrity of the message is also verified.
func DecryptMessage(key, ciphertext []byte, usage uint32, e etype.EType) ([]byte, error) {
	// The length is chosen by whoever encoded the message, so this has to be a returned error rather than a panic.
	//
	// ASVS v5.0.0-1.4.1, v5.0.0-1.4.2: The length of the untrusted ciphertext is checked before it is sliced.
	if min := e.GetConfounderByteSize() + e.GetHMACBitLength()/8; len(ciphertext) < min {
		return nil, fmt.Errorf("ciphertext is too short to be an encrypted message: %d bytes, need at least %d", len(ciphertext), min)
	}

	k, err := e.DeriveKey(key, common.GetUsageKe(usage))
	if err != nil {
		return nil, fmt.Errorf("error deriving key: %w", err)
	}

	b, err := e.DecryptData(k, ciphertext[:len(ciphertext)-e.GetHMACBitLength()/8])
	if err != nil {
		return nil, err
	}

	// ASVS v5.0.0-11.2.5, v5.0.0-11.3.3: A message whose integrity doesn't verify is refused, and its plaintext is not
	// returned. Ciphertext stealing has no padding, so there is no padding oracle.
	if !e.VerifyIntegrity(key, ciphertext, b, usage) {
		return nil, errors.New("integrity verification failed")
	}

	return b[e.GetConfounderByteSize():], nil
}

// VerifyIntegrity verifies the integrity hash at the end of the ciphertext bytes ct against the plaintext pt, which
// includes the confounder.
//
// ASVS v5.0.0-16.5.3: An integrity hash that is missing or cannot be computed fails verification.
func VerifyIntegrity(key, ct, pt []byte, usage uint32, e etype.EType) bool {
	n := e.GetHMACBitLength() / 8

	if len(ct) < n {
		return false
	}

	expected, err := getMAC(key, common.GetUsageKi(usage), pt, e)
	if err != nil {
		return false
	}

	// ASVS v5.0.0-11.2.4: MACs are compared in constant time.
	return hmac.Equal(ct[len(ct)-n:], expected)
}

// GetChecksumHash returns a keyed checksum hash of the bytes provided: https://www.rfc-editor.org/rfc/rfc6803#section-7
func GetChecksumHash(key, data []byte, usage uint32, e etype.EType) ([]byte, error) {
	return getMAC(key, common.GetUsageKc(usage), data, e)
}

// VerifyChecksum compares the checksum of the message bytes is the same as the checksum provided.
//
// ASVS v5.0.0-16.5.3: A checksum that cannot be computed fails verification rather than passing it.
func VerifyChecksum(key, data, chksum []byte, usage uint32, e etype.EType) bool {
	expected, err := GetChecksumHash(key, data, usage, e)
	if err != nil {
		return false
	}

	// ASVS v5.0.0-11.2.4: MACs are compared in constant time.
	return hmac.Equal(chksum, expected)
}
