// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package common provides encryption methods common across encryption types.
package common

import (
	"bytes"
	"crypto/hmac"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/go-krb5/krb5/crypto/etype"
)

// MaxS2KIterations bounds the PBKDF2 iteration count that string-to-key will accept from a string-to-key
// parameter.
//
// ASVS v5.0.0-2.4.1, v5.0.0-15.2.2: Resource demanding work is limited, as the KDC chooses the count and could
// otherwise ask for 2^32 iterations. The limit leaves room for the 600,000 or more that ASVS v5.0.0-11.4.4 asks for.
const MaxS2KIterations = 5000000

// ZeroPad pads bytes with zeros to nearest multiple of message size m.
func ZeroPad(b []byte, m int) ([]byte, error) {
	if m <= 0 {
		return nil, errors.New("Invalid message block size when padding")
	}

	if len(b) == 0 {
		return nil, errors.New("Data not valid to pad: Zero size")
	}

	if l := len(b) % m; l != 0 {
		n := m - l
		z := make([]byte, n)
		b = append(b, z...)
	}

	return b, nil
}

// PKCS7Pad pads bytes according to RFC 2315 to nearest multiple of message size m.
func PKCS7Pad(b []byte, m int) ([]byte, error) {
	if m <= 0 {
		return nil, errors.New("Invalid message block size when padding")
	}

	if len(b) == 0 {
		return nil, errors.New("Data not valid to pad: Zero size")
	}

	n := m - (len(b) % m)
	pb := make([]byte, len(b)+n)
	copy(pb, b)
	copy(pb[len(b):], bytes.Repeat([]byte{byte(n)}, n))

	return pb, nil
}

// PKCS7Unpad removes RFC 2315 padding from byes where message size is m.
//
// MISS ASVS v5.0.0-11.2.5: Padding should be checked in constant time so that it is no padding oracle. This returns at
// the first wrong byte, with an error for each case. No encryption type of this library uses it.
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
	// ASVS v5.0.0-1.4.1: The untrusted padding length is checked before it is used as an index.
	if n == 0 || n > len(b) {
		return nil, errors.New("padded data not valid: Data may not have been padded")
	}

	for i := 0; i < n; i++ {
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

	// ASVS v5.0.0-11.2.1, v5.0.0-11.3.3: The MAC is the HMAC of the Go standard library, over a key that is only used
	// for this purpose.
	mac := hmac.New(etype.GetHashFunc(), k)
	p := make([]byte, len(pt))
	copy(p, pt)
	mac.Write(p)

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
// the expected checksum nil, and hmac.Equal reports two empty slices as equal, so a caller supplying an empty
// checksum was told it verified.
//
// ASVS v5.0.0-16.5.3: A checksum that cannot be computed fails verification rather than passing it.
func VerifyChecksum(key, chksum, msg []byte, usage uint32, etype etype.EType) bool {
	expectedMAC, err := GetChecksumHash(msg, key, usage, etype)
	if err != nil {
		return false
	}

	// ASVS v5.0.0-11.2.4: MACs are compared in constant time.
	return hmac.Equal(chksum, expectedMAC)
}

// GetUsageKc returns the checksum key usage value for the usage number un.
//
// See RFC 3961 5.3 key-derivation function definition.
func GetUsageKc(un uint32) []byte {
	return getUsage(un, 0x99)
}

// GetUsageKe returns the encryption key usage value for the usage number un
//
// See RFC 3961 5.3 key-derivation function definition.
func GetUsageKe(un uint32) []byte {
	return getUsage(un, 0xAA)
}

// GetUsageKi returns the integrity key usage value for the usage number un
//
// See RFC 3961 5.3 key-derivation function definition.
func GetUsageKi(un uint32) []byte {
	return getUsage(un, 0x55)
}

func getUsage(un uint32, o byte) []byte {
	var buf bytes.Buffer
	binary.Write(&buf, binary.BigEndian, un)

	return append(buf.Bytes(), o)
}

// IterationsToS2Kparams converts the number of iterations as an integer to a string representation.
func IterationsToS2Kparams(i uint32) string {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, i)

	return hex.EncodeToString(b)
}
