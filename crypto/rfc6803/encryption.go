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
	// RFC6803 §2 (INFO / FULL): any octet string of the right length is a key.
	if len(key) != e.GetKeyByteSize() {
		return []byte{}, []byte{}, fmt.Errorf("incorrect keysize: expected: %v actual: %v", e.GetKeyByteSize(), len(key))
	}

	b, err := camellia.NewCipher(key)
	if err != nil {
		return []byte{}, []byte{}, fmt.Errorf("error creating cipher: %w", err)
	}

	// ASVS v5.0.0-11.3.2 (L1 / NONE): Camellia isn't on the list of approved ciphers, and CBC mode is legacy. RFC 6803
	// fixes both.
	return encryptCTS(b, data)
}

// EncryptMessage encrypts the message provided using the methods specific to the etype provided as defined in RFC 6803.
// The encrypted data is concatenated with its integrity hash to create an encrypted message.
//
// ASVS v5.0.0-11.3.3 (L2 / FULL): a MAC is added to the ciphertext.
// ASVS v5.0.0-11.3.5 (L3 / NONE): the MAC is over the plaintext, which RFC 6803 fixes.
func EncryptMessage(key, message []byte, usage uint32, e etype.EType) ([]byte, []byte, error) {
	c := make([]byte, e.GetConfounderByteSize())

	// ASVS v5.0.0-11.3.4 (L3 / FULL): the initial vector is all zeros, and the random first block takes its place, so
	// that equal messages encrypt differently.
	// ASVS v5.0.0-11.5.1 (L2 / FULL): the first block has 128 bits from crypto/rand.
	// RFC6803 §6 (INFO / FULL): the confounder has 128 random bits.
	if _, err := rand.Read(c); err != nil {
		return []byte{}, []byte{}, fmt.Errorf("could not generate random confounder: %w", err)
	}

	// RFC 4120 Section 7.5.1 assigns no key usage number zero.
	//
	// ASVS v5.0.0-2.2.1 (L1 / FULL): a message whose key wouldn't be bound to a purpose is refused.
	// RFC3961 §2 (MUST / FULL): key usage zero is refused.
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

	// RFC6803 §6 (INFO / FULL): the ciphertext is the encrypted confounder and message, and then their CMAC with Ki.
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
	// ASVS v5.0.0-1.4.1 (L2 / FULL): the length of the ciphertext is checked before it is sliced.
	// ASVS v5.0.0-1.4.2 (L2 / FULL): what is left without the MAC cannot have a negative length.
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

	// ASVS v5.0.0-11.2.5 (L3 / FULL): no plaintext is returned with the error. Ciphertext stealing has no padding, so
	// there is no padding oracle.
	// ASVS v5.0.0-11.3.3 (L2 / FULL): the plaintext is only returned after the MAC over it has been verified.
	// RFC3961 §3 (MUST / FULL): a message whose integrity is not intact gives an error and no plaintext.
	// RFC6803 §6 (INFO / FULL): the last 16 octets are compared to the CMAC of the decrypted confounder and message.
	if !e.VerifyIntegrity(key, ciphertext, b, usage) {
		return nil, errors.New("integrity verification failed")
	}

	return b[e.GetConfounderByteSize():], nil
}

// VerifyIntegrity verifies the integrity hash at the end of the ciphertext bytes ct against the plaintext pt, which
// includes the confounder.
//
// ASVS v5.0.0-16.5.3 (L2 / FULL): an integrity hash that is missing or cannot be computed fails the verification.
func VerifyIntegrity(key, ct, pt []byte, usage uint32, e etype.EType) bool {
	n := e.GetHMACBitLength() / 8

	if len(ct) < n {
		return false
	}

	expected, err := getMAC(key, common.GetUsageKi(usage), pt, e)
	if err != nil {
		return false
	}

	// ASVS v5.0.0-11.2.4 (L3 / FULL): the MACs are compared in constant time.
	// RFC4493 §2.5 (INFO / FULL): the MAC is computed again and compared as a whole.
	return hmac.Equal(ct[len(ct)-n:], expected)
}

// GetChecksumHash returns a keyed checksum hash of the bytes provided: https://www.rfc-editor.org/rfc/rfc6803#section-7
//
// RFC6803 §7 (INFO / FULL): the checksum is the CMAC of the message with Kc.
func GetChecksumHash(key, data []byte, usage uint32, e etype.EType) ([]byte, error) {
	return getMAC(key, common.GetUsageKc(usage), data, e)
}

// VerifyChecksum compares the checksum of the message bytes is the same as the checksum provided.
//
// ASVS v5.0.0-16.5.3 (L2 / FULL): a checksum that cannot be computed fails the verification.
func VerifyChecksum(key, data, chksum []byte, usage uint32, e etype.EType) bool {
	expected, err := GetChecksumHash(key, data, usage, e)
	if err != nil {
		return false
	}

	// ASVS v5.0.0-11.2.4 (L3 / FULL): the checksums are compared in constant time.
	// RFC4493 §2.5 (INFO / FULL): the MAC is computed again and compared as a whole.
	// RFC6803 §7 (INFO / FULL): a checksum is verified by computing it again.
	return hmac.Equal(chksum, expected)
}
