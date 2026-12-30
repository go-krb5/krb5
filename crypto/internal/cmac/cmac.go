// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package cmac

import (
	"crypto/cipher"
	"crypto/subtle"
)

// Size is the size of a CMAC in bytes, which is the block size of the cipher.
const Size = 16

// CMAC computes message authentication codes with one key.
type CMAC struct {
	b      cipher.Block
	k1, k2 [Size]byte
}

// New returns a CMAC for a block cipher, which must have a block of 128 bits.
func New(b cipher.Block) *CMAC {
	if b.BlockSize() != Size {
		panic("cmac: cipher does not have a block of 128 bits")
	}

	c := &CMAC{b: b}

	// RFC4493 §2.3 (INFO / FULL): the two subkeys are the encryption of zero, doubled once and twice. This works with
	// any cipher of 128 bits, and the library has it with Camellia.
	b.Encrypt(c.k1[:], c.k1[:])
	double(&c.k1)

	c.k2 = c.k1
	double(&c.k2)

	return c
}

// MAC returns the message authentication code of m.
//
// RFC4493 §2.2 (INFO / FULL): this is a CBC-MAC whose last block has a subkey added.
func (c *CMAC) MAC(m []byte) []byte {
	x := make([]byte, Size)

	for len(m) > Size {
		subtle.XORBytes(x, x, m[:Size])
		c.b.Encrypt(x, x)

		m = m[Size:]
	}

	// The last block, which is only incomplete if the message is empty or is not a multiple of the block size.
	subtle.XORBytes(x, x, m)

	// RFC4493 §2.4 (INFO / FULL): a complete last block has K1 added, and an incomplete or empty one is padded with a
	// one and zeros and has K2 added.
	if len(m) == Size {
		subtle.XORBytes(x, x, c.k1[:])
	} else {
		x[len(m)] ^= 0b10000000
		subtle.XORBytes(x, x, c.k2[:])
	}

	c.b.Encrypt(x, x)

	return x
}

// double multiplies by x in GF(2^128), without a branch on the bit that is shifted out.
//
// RFC4493 §2.3 (INFO / FULL): the shift has 0x87 added if a one was shifted out.
func double(b *[Size]byte) {
	var carry byte

	for i := len(b) - 1; i >= 0; i-- {
		carry, b[i] = b[i]>>7, b[i]<<1|carry
	}

	b[len(b)-1] ^= carry * 0b10000111
}
