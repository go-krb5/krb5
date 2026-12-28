// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package rfc4757

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/rc4" //nolint:gosec // G503: RFC 4757 defines the encryption type with it.
	"errors"
	"fmt"
	"slices"

	"github.com/go-krb5/krb5/crypto/etype"
)

// EncryptData encrypts the data provided using methods specific to the etype provided as defined in RFC 4757.
//
// UNAVOIDABLE MISS ASVS v5.0.0-11.2.3, v5.0.0-11.3.2: RC4 is a disallowed cipher. It is only used when
// RegisterDeprecatedRC4HMAC was called. RFC 4757 defines the encryption type with it.
func EncryptData(key, data []byte, e etype.EType) ([]byte, error) {
	if len(key) != e.GetKeyByteSize() {
		return []byte{}, fmt.Errorf("incorrect keysize: expected: %v actual: %v", e.GetKeyByteSize(), len(key))
	}

	rc4Cipher, err := rc4.NewCipher(key) //nolint:gosec // G405: see the import.
	if err != nil {
		return []byte{}, fmt.Errorf("error creating RC4 cipher: %w", err)
	}

	ed := make([]byte, len(data))

	copy(ed, data)

	rc4Cipher.XORKeyStream(ed, ed)

	return ed, nil
}

// DecryptData decrypts the data provided using the methods specific to the etype provided as defined in RFC 4757.
func DecryptData(key, data []byte, e etype.EType) ([]byte, error) {
	return EncryptData(key, data, e)
}

// EncryptMessage encrypts the message provided using the methods specific to the etype provided as defined in RFC 4757.
// The encrypted data is concatenated with its RC4 header containing integrity checksum and confounder to create an encrypted message.
//
// ASVS v5.0.0-11.3.3: The ciphertext is combined with a MAC to detect modification.
//
// UNAVOIDABLE MISS ASVS v5.0.0-11.3.5: The MAC should be over the ciphertext. RFC 4757 Section 5 has it over the
// plaintext.
func EncryptMessage(key, data []byte, usage uint32, export bool, e etype.EType) ([]byte, error) {
	confounder := make([]byte, e.GetConfounderByteSize())

	// ASVS v5.0.0-11.3.4: The key of the stream depends on this value from a CSPRNG, so that a keystream is not reused
	// for another message.
	//
	// UNAVOIDABLE MISS ASVS v5.0.0-11.5.1: A random value should have 128 bits of entropy. RFC 4757 fixes it at 64.
	_, err := rand.Read(confounder)
	if err != nil {
		return []byte{}, fmt.Errorf("error generating confounder: %w", err)
	}

	k1 := key
	k2 := HMAC(k1, UsageToMSMsgType(usage))

	toenc := slices.Concat(confounder, data)
	chksum := HMAC(k2, toenc)
	k3 := HMAC(k2, chksum)

	ed, err := EncryptData(k3, toenc, e)
	if err != nil {
		return []byte{}, fmt.Errorf("error encrypting data: %w", err)
	}

	msg := slices.Concat(chksum, ed)

	return msg, nil
}

// DecryptMessage decrypts the message provided using the methods specific to the etype provided as defined in RFC 4757.
// The integrity of the message is also verified.
func DecryptMessage(key, data []byte, usage uint32, export bool, e etype.EType) ([]byte, error) {
	// An encrypted message is the checksum followed by the encrypted confounder and message. Anything shorter than
	// a checksum plus a confounder cannot be one, and splitting it anyway would index out of range. The length is
	// chosen by whoever encoded the message, so this has to be a returned error rather than a panic.
	//
	// ASVS v5.0.0-1.4.1, v5.0.0-1.4.2: The length of the untrusted ciphertext is checked before it is sliced.
	if min := e.GetHMACBitLength()/8 + e.GetConfounderByteSize(); len(data) < min {
		return nil, fmt.Errorf("ciphertext is too short to be an encrypted message: %d bytes, need at least %d", len(data), min)
	}

	checksum := data[:e.GetHMACBitLength()/8]
	ct := data[e.GetHMACBitLength()/8:]
	_, k2, k3 := deriveKeys(key, checksum, usage)

	pt, err := DecryptData(k3, ct, e)
	if err != nil {
		return []byte{}, fmt.Errorf("error decrypting data: %w", err)
	}

	// ASVS v5.0.0-11.2.5, v5.0.0-11.3.3: A message whose integrity doesn't verify is refused, and its plaintext is not
	// returned.
	if !VerifyIntegrity(k2, pt, data, e) {
		return []byte{}, errors.New("integrity checksum incorrect")
	}

	return pt[e.GetConfounderByteSize():], nil
}

// VerifyIntegrity checks the integrity checksum of the data matches that calculated from the decrypted data.
//
// Data too short to carry the checksum fails verification rather than indexing past its end.
func VerifyIntegrity(key, pt, data []byte, e etype.EType) bool {
	if len(data) < e.GetHMACBitLength()/8 {
		return false
	}

	chksum := HMAC(key, pt)

	// ASVS v5.0.0-11.2.4: MACs are compared in constant time.
	return hmac.Equal(chksum, data[:e.GetHMACBitLength()/8])
}
