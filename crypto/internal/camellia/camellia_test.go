// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package camellia

import (
	"encoding/hex"
	"math/bits"
	"math/rand/v2"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The table of SBOX1 in RFC 3713 Section 2.4.1.
var tableSBOX1 = [256]byte{
	112, 130, 44, 236, 179, 39, 192, 229, 228, 133, 87, 53, 234, 12, 174, 65,
	35, 239, 107, 147, 69, 25, 165, 33, 237, 14, 79, 78, 29, 101, 146, 189,
	134, 184, 175, 143, 124, 235, 31, 206, 62, 48, 220, 95, 94, 197, 11, 26,
	166, 225, 57, 202, 213, 71, 93, 61, 217, 1, 90, 214, 81, 86, 108, 77,
	139, 13, 154, 102, 251, 204, 176, 45, 116, 18, 43, 32, 240, 177, 132, 153,
	223, 76, 203, 194, 52, 126, 118, 5, 109, 183, 169, 49, 209, 23, 4, 215,
	20, 88, 58, 97, 222, 27, 17, 28, 50, 15, 156, 22, 83, 24, 242, 34,
	254, 68, 207, 178, 195, 181, 122, 145, 36, 8, 232, 168, 96, 252, 105, 80,
	170, 208, 160, 125, 161, 137, 98, 151, 84, 91, 30, 149, 224, 255, 100, 210,
	16, 196, 0, 72, 163, 247, 117, 219, 138, 3, 230, 218, 9, 63, 221, 148,
	135, 92, 131, 2, 205, 74, 144, 51, 115, 103, 246, 243, 157, 127, 191, 226,
	82, 155, 216, 38, 200, 55, 198, 59, 129, 150, 111, 75, 19, 190, 99, 46,
	233, 121, 167, 140, 159, 110, 188, 142, 41, 245, 249, 182, 47, 253, 180, 89,
	120, 152, 6, 106, 231, 70, 113, 186, 212, 37, 171, 66, 136, 162, 141, 250,
	114, 7, 185, 85, 248, 238, 172, 10, 54, 73, 42, 104, 60, 56, 241, 164,
	64, 40, 211, 123, 187, 201, 67, 193, 21, 227, 173, 244, 119, 199, 128, 158,
}

// TestCipher has the test vectors of RFC 3713 Appendix A.
func TestCipher(t *testing.T) {
	t.Parallel()

	const plain = "0123456789abcdeffedcba9876543210"

	testCases := []struct {
		name     string
		key      string
		expected string
	}{
		{"128", "0123456789abcdeffedcba9876543210", "67673138549669730857065648eabe43"},
		{"256", "0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff", "9acc237dff16d76c20ef7c919e3a7509"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			key, err := hex.DecodeString(tc.key)
			require.NoError(t, err)

			have, err := hex.DecodeString(plain)
			require.NoError(t, err)

			b, err := NewCipher(key)
			require.NoError(t, err)
			assert.Equal(t, BlockSize, b.BlockSize())

			b.Encrypt(have, have)
			assert.Equal(t, tc.expected, hex.EncodeToString(have))

			b.Decrypt(have, have)
			assert.Equal(t, plain, hex.EncodeToString(have))
		})
	}
}

func TestSBoxesShouldMatchTheTableOfTheRFC(t *testing.T) {
	t.Parallel()

	for x := range 256 {
		s1 := tableSBOX1[x]
		s2, s3, s4 := bits.RotateLeft8(s1, 1), bits.RotateLeft8(s1, 7), tableSBOX1[bits.RotateLeft8(byte(x), 1)]

		assert.Equal(t, join([8]byte{s1, s2, s3, s4, s2, s3, s4, s1}), s(uint64(x)*lsb), "octet %#x", x)
	}
}

func TestSBoxesShouldNotMixOctets(t *testing.T) {
	t.Parallel()

	rng := rand.New(rand.NewPCG(3713, 6803)) //nolint:gosec // G404: the same inputs each time.

	for range 1000 {
		x := rng.Uint64()

		var expected uint64

		for i := 0; i < 64; i += 8 {
			expected |= s(x>>i&0xFF*lsb) & (0xFF << i)
		}

		require.Equal(t, expected, s(x), "%#x", x)
	}
}

func TestPShouldMatchTheEquationsOfTheRFC(t *testing.T) {
	t.Parallel()

	rng := rand.New(rand.NewPCG(3713, 6803)) //nolint:gosec // G404: the same inputs each time.

	for range 1000 {
		x := rng.Uint64()

		var v [8]byte

		for i := range v {
			v[i] = byte(x >> (56 - 8*i)) //nolint:gosec // G115: one octet.
		}

		t1, t2, t3, t4, t5, t6, t7, t8 := v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]

		require.Equal(t, join([8]byte{
			t1 ^ t3 ^ t4 ^ t6 ^ t7 ^ t8,
			t1 ^ t2 ^ t4 ^ t5 ^ t7 ^ t8,
			t1 ^ t2 ^ t3 ^ t5 ^ t6 ^ t8,
			t2 ^ t3 ^ t4 ^ t5 ^ t6 ^ t7,
			t1 ^ t2 ^ t6 ^ t7 ^ t8,
			t2 ^ t3 ^ t5 ^ t7 ^ t8,
			t3 ^ t4 ^ t5 ^ t6 ^ t8,
			t1 ^ t4 ^ t5 ^ t6 ^ t7,
		}), p(x))
	}
}

func TestNewCipherShouldRefuseKeySizes(t *testing.T) {
	t.Parallel()

	for _, n := range []int{0, 15, 17, 24, 31, 33} {
		b, err := NewCipher(make([]byte, n))
		assert.Nil(t, b)
		assert.Equal(t, KeySizeError(n), err)
	}

	assert.EqualError(t, KeySizeError(24), "camellia: invalid key size 24")
}

func TestCipherShouldPanicWithoutAFullBlock(t *testing.T) {
	t.Parallel()

	b, err := NewCipher(make([]byte, keySize128))
	require.NoError(t, err)

	full, short := make([]byte, BlockSize), make([]byte, BlockSize-1)

	assert.PanicsWithValue(t, "camellia: input not full block", func() { b.Encrypt(full, short) })
	assert.PanicsWithValue(t, "camellia: output not full block", func() { b.Decrypt(short, full) })
}

func BenchmarkEncrypt(b *testing.B) {
	for name, size := range map[string]int{"128": keySize128, "256": keySize256} {
		b.Run(name, func(b *testing.B) {
			c, err := NewCipher(make([]byte, size))
			require.NoError(b, err)

			x := make([]byte, BlockSize)

			b.SetBytes(BlockSize)

			for b.Loop() {
				c.Encrypt(x, x)
			}
		})
	}
}

func join(b [8]byte) (x uint64) {
	for _, o := range b {
		x = x<<8 | uint64(o)
	}

	return x
}
