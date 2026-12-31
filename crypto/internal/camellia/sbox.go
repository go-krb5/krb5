// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package camellia

// s applies the S-box of each of the eight octets, which RFC 3713 Section 2.4.1 defines with SBOX1 alone:
//
//	SBOX2[x] = SBOX1[x] <<< 1
//	SBOX3[x] = SBOX1[x] <<< 7
//	SBOX4[x] = SBOX1[x <<< 1]
//
// All eight are computed at once. Shifting x right by n has bit n of every octet at the lowest bit of that octet. The
// other bits are of no use, and are cleared at the end.
//
// RFC3713 §2.4.1 (INFO / FULL): the octets go through SBOX1, SBOX2, SBOX3, SBOX4, SBOX2, SBOX3, SBOX4 and SBOX1.
func s(x uint64) uint64 {
	x = x&^maskSBOX4 | rotl1(x)&maskSBOX4

	y0, y1, y2, y3, y4, y5, y6, y7 := sbox1(x, x>>1, x>>2, x>>3, x>>4, x>>5, x>>6, x>>7)

	x = y0&lsb | y1&lsb<<1 | y2&lsb<<2 | y3&lsb<<3 | y4&lsb<<4 | y5&lsb<<5 | y6&lsb<<6 | y7&lsb<<7

	return x&^(maskSBOX2|maskSBOX3) | rotl1(x)&maskSBOX2 | rotl7(x)&maskSBOX3
}

func rotl1(x uint64) uint64 { return x<<1&^lsb | x>>7&lsb }

func rotl7(x uint64) uint64 { return x>>1&^msb | x<<7&msb }

// sbox1 is SBOX1 as a circuit, where x0 is the least significant bit of the input, and y0 that of the output.
//
// The table in RFC 3713 is that of an inversion in GF(2^8) between two affine functions, h(g(f(x ^ 0xc5))) ^ 0x6e, which
// the specification of Camellia by its authors gives. The inversion g is in GF((2^4)^2), where GF(2^4) has the
// polynomial a^4 + a + 1 and the extension b^2 + b + a^3 + 1:
//
//	d = (a^3 + 1)h^2 + hl + l^2
//	(hb + l)^-1 = (h/d)b + (h + l)/d
func sbox1(x0, x1, x2, x3, x4, x5, x6, x7 uint64) (y0, y1, y2, y3, y4, y5, y6, y7 uint64) {
	// Exclusive or with 0xc5.
	x0, x2, x6, x7 = ^x0, ^x2, ^x6, ^x7

	// The function f.
	h3, h2, h1, h0 := x2^x6, x1^x7, x0^x3^x5, x0^x5
	l3, l2, l1, l0 := x1^x4, x3^x6, x0^x7, x2^x4

	s0, s1, s2, s3 := h0^l0, h1^l1, h2^l2, h3^l3

	d0, d1, d2, d3 := mul(l0, l1, l2, l3, s0, s1, s2, s3)
	d0 ^= h0
	d1 ^= h1 ^ h3
	d2 ^= h3
	d3 ^= h0 ^ h2

	i0, i1, i2, i3 := inv(d0, d1, d2, d3)

	h0, h1, h2, h3 = mul(h0, h1, h2, h3, i0, i1, i2, i3)
	l0, l1, l2, l3 = mul(s0, s1, s2, s3, i0, i1, i2, i3)

	// The function h, and exclusive or with 0x6e.
	return l2 ^ h1, ^(l3 ^ h3), ^(l0 ^ h3), ^(l1 ^ h1), l0 ^ h2, ^(l1 ^ h0), ^(l2 ^ h2), l3 ^ l2 ^ h2
}

// Multiplication in GF(2^4).
func mul(a0, a1, a2, a3, b0, b1, b2, b3 uint64) (c0, c1, c2, c3 uint64) {
	c4 := a1&b3 ^ a2&b2 ^ a3&b1
	c5 := a2&b3 ^ a3&b2
	c6 := a3 & b3

	return a0&b0 ^ c4,
		a0&b1 ^ a1&b0 ^ c4 ^ c5,
		a0&b2 ^ a1&b1 ^ a2&b0 ^ c5 ^ c6,
		a0&b3 ^ a1&b2 ^ a2&b1 ^ a3&b0 ^ c6
}

// Inversion in GF(2^4), where the inverse of zero is zero.
func inv(a0, a1, a2, a3 uint64) (c0, c1, c2, c3 uint64) {
	return a0 ^ a1 ^ a2 ^ a3 ^ a0&a2 ^ a1&a2&^a0 ^ a1&a2&a3,
		a3 ^ a0&a1 ^ a0&a2 ^ a1&a2 ^ a1&a3&^a0,
		a2 ^ a3 ^ a0&a1 ^ a0&a2 ^ a0&a3&^a2,
		a1 ^ a2 ^ a3 ^ a0&a3 ^ a1&a3 ^ a2&a3&^a1
}
