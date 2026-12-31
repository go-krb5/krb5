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
// ASVS v5.0.0-11.2.3 (L2 / NONE): known biases of RC4 leave it with less than 128 bits of security. RFC 4757 fixes it,
// and it is only used after RegisterDeprecatedRC4HMAC.
// ASVS v5.0.0-11.3.2 (L1 / NONE): RC4 is a disallowed cipher. RFC 4757 fixes it, and it is only used after
// RegisterDeprecatedRC4HMAC.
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
// ASVS v5.0.0-11.3.3 (L2 / PARTIAL): a MAC is added to the ciphertext, but it is HMAC-MD5, which isn't approved.
// ASVS v5.0.0-11.3.5 (L3 / NONE): the MAC is over the plaintext, which RFC 4757 fixes.
// RFC4757 §5 (INFO / PARTIAL): this is the function ENCRYPT, but for RC4-HMAC only. The export argument is ignored, so
// RC4-HMAC-EXP is not supported.
func EncryptMessage(key, data []byte, usage uint32, export bool, e etype.EType) ([]byte, error) {
	confounder := make([]byte, e.GetConfounderByteSize())

	// ASVS v5.0.0-11.3.4 (L3 / FULL): the key of the stream depends on the confounder, so that equal messages don't
	// have the same keystream.
	// ASVS v5.0.0-11.5.1 (L2 / PARTIAL): the confounder is from crypto/rand, but RFC 4757 fixes it at 64 bits.
	// RFC3961 §3 (SHOULD / FULL): a random confounder makes equal messages encrypt differently.
	_, err := rand.Read(confounder)
	if err != nil {
		return []byte{}, fmt.Errorf("error generating confounder: %w", err)
	}

	// RFC3961 §2 (MUST / NONE): key usage zero is not permitted, but is not refused here.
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
//
// RFC4757 §5 (INFO / PARTIAL): this is the function DECRYPT, but for RC4-HMAC only, as the export argument is ignored.
func DecryptMessage(key, data []byte, usage uint32, export bool, e etype.EType) ([]byte, error) {
	// An encrypted message is the checksum followed by the encrypted confounder and message. Anything shorter than
	// a checksum plus a confounder cannot be one, and splitting it anyway would index out of range. The length is
	// chosen by whoever encoded the message, so this has to be a returned error rather than a panic.
	//
	// ASVS v5.0.0-1.4.1 (L2 / FULL): the length of the ciphertext is checked before it is sliced.
	// ASVS v5.0.0-1.4.2 (L2 / FULL): what is left without the checksum cannot have a negative length.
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

	// ASVS v5.0.0-11.2.5 (L3 / FULL): no plaintext is returned with the error.
	// ASVS v5.0.0-11.3.3 (L2 / FULL): the plaintext is only returned after the checksum over it has been verified.
	// RFC3961 §3 (MUST / FULL): a message whose integrity is not intact gives an error and no plaintext.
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

	// ASVS v5.0.0-11.2.4 (L3 / FULL): the checksums are compared in constant time.
	return hmac.Equal(chksum, data[:e.GetHMACBitLength()/8])
}
