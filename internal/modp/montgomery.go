// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package modp

import (
	"encoding/binary"
	"math/bits"
)

// Numbers are slices of 64-bit limbs, with the lowest first. All those of a modulus have the same length.
type modulus struct {
	p []uint64

	// -p^-1 mod 2^64.
	inverse uint64

	// R and R^2 mod p, where R is 2 to the power of the bits of p.
	one    []uint64
	square []uint64
}

// The prime has to have its highest bit set and a multiple of 64 bits. It is public, so what is made from it here can take
// any time.
func newModulus(prime []byte) *modulus {
	m := &modulus{p: limbs(prime)}
	n := len(m.p)

	// Newton's iteration doubles the number of bits that are right, which are three at the start for any odd number.
	inverse := m.p[0]
	for range 5 {
		inverse *= 2 - m.p[0]*inverse
	}

	m.inverse = -inverse

	// As p is above R/2, R mod p is R - p.
	m.one = make([]uint64, n)
	subtract(m.one, make([]uint64, n), m.p)

	m.square = append([]uint64(nil), m.one...)
	for range 64 * n {
		m.double(m.square)
	}

	return m
}

func (m *modulus) double(x []uint64) {
	var carry uint64

	for i := range x {
		x[i], carry = bits.Add64(x[i], x[i], carry)
	}

	m.reduce(x, carry)
}

// Subtracts p from x, which has the carry as a further limb and is below 2p, unless it is below p.
func (m *modulus) reduce(x []uint64, carry uint64) {
	difference := make([]uint64, len(x))
	borrow := subtract(difference, x, m.p)

	// The difference counts if there was a carry or no borrow. A carry always comes with a borrow.
	choose(x, difference, -(carry | (1 ^ borrow)))
}

// Sets z to x*y/R mod p. The arguments can be the same slice.
func (m *modulus) multiply(z, x, y []uint64) {
	n := len(m.p)
	t := make([]uint64, 2*n)

	for i := range n {
		t[i+n] = addProduct(t[i:i+n], x, y[i])
	}

	// Each round adds the multiple of p that makes the lowest limb zero, which divides by 2^64 in the end.
	var carry uint64

	for i := range n {
		high := addProduct(t[i:i+n], m.p, t[i]*m.inverse)
		t[i+n], carry = bits.Add64(t[i+n], high, carry)
	}

	copy(z, t[n:])
	m.reduce(z, carry)
}

// Returns base^exponent mod p, where base is below p. The length of the exponent is public, and its value isn't.
func (m *modulus) exponentiate(base []uint64, exponent []byte) []uint64 {
	n := len(m.p)

	var table [windowSize][]uint64

	table[0] = m.one
	table[1] = make([]uint64, n)
	m.multiply(table[1], base, m.square)

	for i := 2; i < windowSize; i++ {
		table[i] = make([]uint64, n)
		m.multiply(table[i], table[i-1], table[1])
	}

	z := append([]uint64(nil), m.one...)
	factor := make([]uint64, n)

	// ASVS v5.0.0-11.2.4 (L3 / FULL): every window of the exponent takes the same multiplications, also when it is zero,
	// and all entries of the table are read for it. No branch and no index depends on a secret.
	for _, b := range exponent {
		for _, window := range [2]uint64{uint64(b >> windowBits), uint64(b & (windowSize - 1))} {
			for range windowBits {
				m.multiply(z, z, z)
			}

			for i := range table {
				choose(factor, table[i], equal(window, uint64(i)))
			}

			m.multiply(z, z, factor)
		}
	}

	// A multiplication with 1 takes R out again.
	last := make([]uint64, n)
	last[0] = 1
	m.multiply(z, z, last)

	return z
}

// Adds x*y to z and returns the limb above.
func addProduct(z, x []uint64, y uint64) uint64 {
	var high uint64

	for i := range z {
		h, l := bits.Mul64(x[i], y)

		var carry uint64

		l, carry = bits.Add64(l, high, 0)
		h += carry

		z[i], carry = bits.Add64(z[i], l, 0)
		high = h + carry
	}

	return high
}

func subtract(z, x, y []uint64) (borrow uint64) {
	for i := range z {
		z[i], borrow = bits.Sub64(x[i], y[i], borrow)
	}

	return borrow
}

// Sets z to x if all bits of the mask are set, and leaves it if none is.
func choose(z, x []uint64, mask uint64) {
	for i := range z {
		z[i] ^= mask & (z[i] ^ x[i])
	}
}

// Returns a mask with all bits set if the numbers, which are below 2^63, are the same.
func equal(x, y uint64) uint64 {
	return -(((x ^ y) - 1) >> 63)
}

func limbs(b []byte) []uint64 {
	x := make([]uint64, len(b)/8)
	for i := range x {
		x[i] = binary.BigEndian.Uint64(b[len(b)-8*(i+1):])
	}

	return x
}

func octets(x []uint64) []byte {
	b := make([]byte, 8*len(x))
	for i := range x {
		binary.BigEndian.PutUint64(b[len(b)-8*(i+1):], x[i])
	}

	return b
}
