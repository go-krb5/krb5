// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package camellia

// BlockSize is the Camellia block size in bytes.
const BlockSize = 16

const (
	keySize128 = 16
	keySize256 = 32

	rounds128 = 18
	rounds256 = 24

	// The FL and FLINV functions are between each group of this many rounds.
	roundsPerGroup = 6
)

// The constants of the key schedule, RFC 3713 Section 2.2.
const (
	sigma1 = 0xA09E667F3BCC908B
	sigma2 = 0xB67AE8584CAA73B2
	sigma3 = 0xC6EF372FE94F82BE
	sigma4 = 0x54FF53A5F1D36F1C
	sigma5 = 0x10E527FADE682D1D
	sigma6 = 0xB05688C2B3E6C1FD
)

const (
	// The least and the most significant bit of each octet.
	lsb = 0x0101010101010101
	msb = 0x8080808080808080

	// The octets of the input to the F-function that go through each of the S-boxes derived from SBOX1. The others go
	// through SBOX1 itself. See RFC 3713 Section 2.4.1.
	maskSBOX2 = 0x00FF0000FF000000
	maskSBOX3 = 0x0000FF0000FF0000
	maskSBOX4 = 0x000000FF0000FF00
)
