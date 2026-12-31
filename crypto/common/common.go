// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package common

import (
	"bytes"
	"crypto/hmac"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

	"github.com/go-krb5/krb5/crypto/etype"
)

// ZeroPad pads bytes with zeros to nearest multiple of message size m.
func ZeroPad(b []byte, m int) ([]byte, error) {
	if m <= 0 {
		return nil, errors.New("invalid message block size when padding")
	}

	if len(b) == 0 {
		return nil, errors.New("data not valid to pad: Zero size")
	}

	if l := len(b) % m; l != 0 {
		n := m - l
		b = append(slices.Clip(b), make([]byte, n)...)
	}

	return b, nil
}

// PKCS7Pad pads bytes according to RFC 2315 to nearest multiple of message size m.
func PKCS7Pad(b []byte, m int) ([]byte, error) {
	if m <= 0 {
		return nil, errors.New("invalid message block size when padding")
	}

	if len(b) == 0 {
		return nil, errors.New("data not valid to pad: Zero size")
	}

	n := m - (len(b) % m)
	pb := make([]byte, len(b)+n)
	copy(pb, b)
	copy(pb[len(b):], bytes.Repeat([]byte{byte(n)}, n)) //nolint:gosec // G115: the padding of RFC 2315 is below 256.

	return pb, nil
}

// PKCS7Unpad removes RFC 2315 padding from byes where message size is m.
//
// ASVS v5.0.0-11.2.5 (L3 / NONE): it returns at the first wrong byte, with another error for each case, so it can serve
// as a padding oracle. No encryption type here uses it.
func PKCS7Unpad(b []byte, m int) ([]byte, error) {
	if m <= 0 {
		return nil, errors.New("invalid message block size when unpadding")
	}

	if len(b) == 0 {
		return nil, errors.New("padded data not valid: Zero size")
	}

	if len(b)%m != 0 {
		return nil, errors.New("padded data not valid: Not multiple of message block size")
	}

	c := b[len(b)-1]

	n := int(c)
	// ASVS v5.0.0-1.4.1 (L2 / FULL): the length in the padding is checked before it is used as an index.
	if n == 0 || n > len(b) {
		return nil, errors.New("padded data not valid: Data may not have been padded")
	}

	for i := range n {
		if b[len(b)-n+i] != c {
			return nil, errors.New("padded data not valid")
		}
	}

	return b[:len(b)-n], nil
}

// GetHash generates the keyed hash value according to the etype's hash function.
func GetHash(pt, key []byte, usage []byte, etype etype.EType) ([]byte, error) {
	k, err := etype.DeriveKey(key, usage)
	if err != nil {
		return nil, fmt.Errorf("unable to derive key for checksum: %w", err)
	}

	// ASVS v5.0.0-11.2.1 (L2 / FULL): the HMAC is that of the Go standard library.
	// ASVS v5.0.0-11.3.3 (L2 / FULL): each MAC has a key of its own, derived for its purpose.
	// RFC3961 §5.4 (INFO / FULL): the checksum is the HMAC of the message with Kc.
	// RFC8009 §6 (INFO / FULL): the checksum is the HMAC of the message with Kc.
	mac := hmac.New(etype.GetHashFunc(), k)
	p := make([]byte, len(pt))
	copy(p, pt)
	mac.Write(p)

	// RFC3961 §5.2 (INFO / FULL): only the leading octets of the HMAC are used, as many as the encryption type says.
	return mac.Sum(nil)[:etype.GetHMACBitLength()/8], nil
}

// GetChecksumHash returns a keyed checksum hash of the bytes provided.
func GetChecksumHash(b, key []byte, usage uint32, etype etype.EType) ([]byte, error) {
	return GetHash(b, key, GetUsageKc(usage), etype)
}

// GetIntegrityHash returns a keyed integrity hash of the bytes provided.
func GetIntegrityHash(b, key []byte, usage uint32, etype etype.EType) ([]byte, error) {
	return GetHash(b, key, GetUsageKi(usage), etype)
}

// VerifyChecksum compares the checksum of the msg bytes is the same as the checksum provided.
//
// A checksum that could not be computed fails verification rather than being compared. Discarding the error left
// the expected checksum nil, and [hmac.Equal] reports two empty slices as equal, so a caller supplying an empty
// checksum was told it verified.
//
// ASVS v5.0.0-16.5.3 (L2 / FULL): a checksum that cannot be computed fails the verification.
func VerifyChecksum(key, chksum, msg []byte, usage uint32, etype etype.EType) bool {
	expectedMAC, err := GetChecksumHash(msg, key, usage, etype)
	if err != nil {
		return false
	}

	// ASVS v5.0.0-11.2.4 (L3 / FULL): the checksums are compared in constant time.
	return hmac.Equal(chksum, expectedMAC)
}

// GetUsageKc returns the checksum key usage value for the usage number un.
//
// See RFC 3961 5.3 key-derivation function definition.
//
// RFC3961 §5.3 (INFO / FULL): the constant for Kc is the usage as four octets in big-endian order and 0x99.
// RFC6803 §6 (INFO / FULL): the constant for Kc is the same.
// RFC8009 §5 (INFO / FULL): the constant for Kc is the same.
func GetUsageKc(un uint32) []byte {
	// RFC3961 §2 (MUST / NONE): key usage zero is not permitted, but a checksum is computed and verified with it.
	return getUsage(un, 0x99)
}

// GetUsageKe returns the encryption key usage value for the usage number un
//
// See RFC 3961 5.3 key-derivation function definition.
//
// RFC3961 §5.3 (INFO / FULL): the constant for Ke is the usage as four octets in big-endian order and 0xAA.
// RFC6803 §6 (INFO / FULL): the constant for Ke is the same.
// RFC8009 §5 (INFO / FULL): the constant for Ke is the same.
func GetUsageKe(un uint32) []byte {
	return getUsage(un, 0xAA)
}

// GetUsageKi returns the integrity key usage value for the usage number un
//
// See RFC 3961 5.3 key-derivation function definition.
//
// RFC3961 §5.3 (INFO / FULL): the constant for Ki is the usage as four octets in big-endian order and 0x55.
// RFC6803 §6 (INFO / FULL): the constant for Ki is the same.
// RFC8009 §5 (INFO / FULL): the constant for Ki is the same.
func GetUsageKi(un uint32) []byte {
	return getUsage(un, 0x55)
}

func getUsage(un uint32, o byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, un), o)
}

// IterationsToS2Kparams converts the number of iterations as an integer to a string representation.
func IterationsToS2Kparams(i uint32) string {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, i)

	return hex.EncodeToString(b)
}
