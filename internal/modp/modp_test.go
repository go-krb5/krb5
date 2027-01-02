// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package modp

import (
	"bytes"
	"crypto/rand"
	"math/big"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// RFC 2409 Section 6.2 and RFC 3526 Sections 3 and 5.
func TestGroups(t *testing.T) {
	t.Parallel()

	for _, tc := range groups() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			p := new(big.Int).SetBytes(tc.have.Prime())
			assert.Equal(t, tc.bits, p.BitLen())
			assert.Equal(t, tc.bits/8, tc.have.Size())
			assert.True(t, p.ProbablyPrime(10))
			assert.True(t, new(big.Int).Rsh(p, 1).ProbablyPrime(10), "a safe prime")

			// The formula in the specifications has the highest and lowest 64 bits set.
			assert.Equal(t, bytes.Repeat([]byte{0xff}, 8), tc.have.Prime()[:8])
			assert.Equal(t, bytes.Repeat([]byte{0xff}, 8), tc.have.Prime()[tc.bits/8-8:])
		})
	}
}

func TestExponentiation(t *testing.T) {
	t.Parallel()

	for _, tc := range groups() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			p := new(big.Int).SetBytes(tc.have.Prime())
			last := new(big.Int).Sub(p, big.NewInt(1))

			bases := slices.Grow([]*big.Int{big.NewInt(0), big.NewInt(1), big.NewInt(2), last, new(big.Int).Sub(p, big.NewInt(2))}, 5)
			exponents := slices.Grow([][]byte{make([]byte, 64), append(make([]byte, 63), 1), bytes.Repeat([]byte{0xff}, 64), {0x10}, {0x01, 0x00}}, 6)

			// One as long as the modulus takes too long in the larger groups.
			if tc.bits == 1024 {
				exponents = append(exponents, last.Bytes())
			}

			for range 5 {
				base, err := rand.Int(rand.Reader, p)
				require.NoError(t, err)

				exponent := make([]byte, 64)
				_, err = rand.Read(exponent)
				require.NoError(t, err)

				bases, exponents = append(bases, base), append(exponents, exponent)
			}

			m := tc.have.modulus()

			for _, base := range bases {
				for _, exponent := range exponents {
					expected := new(big.Int).Exp(base, new(big.Int).SetBytes(exponent), p)
					actual := m.exponentiate(limbs(base.FillBytes(make([]byte, tc.have.Size()))), exponent)
					require.Equal(t, expected.FillBytes(make([]byte, tc.have.Size())), octets(actual), "%x ^ %x", base, exponent)
				}
			}
		})
	}
}

// Limbs at their limits are where a carry would be lost.
func FuzzMultiply(f *testing.F) {
	size := Group2().Size()
	f.Add(bytes.Repeat([]byte{0xff}, size), bytes.Repeat([]byte{0xff}, size))
	f.Add(append(bytes.Repeat([]byte{0xff}, 8), make([]byte, size-8)...), bytes.Repeat([]byte{0, 0xff}, size/2))
	f.Add(make([]byte, size), []byte{1})

	m := Group2().modulus()
	p := new(big.Int).SetBytes(Group2().Prime())
	inverse := new(big.Int).ModInverse(new(big.Int).Lsh(big.NewInt(1), uint(8*size)), p)

	f.Fuzz(func(t *testing.T, a, b []byte) {
		x, y := new(big.Int).SetBytes(a), new(big.Int).SetBytes(b)
		x.Mod(x, p)
		y.Mod(y, p)

		expected := new(big.Int).Mul(x, y)
		expected.Mod(expected.Mul(expected, inverse), p)

		actual := make([]uint64, len(m.p))
		m.multiply(actual, limbs(x.FillBytes(make([]byte, size))), limbs(y.FillBytes(make([]byte, size))))
		require.Equal(t, expected.FillBytes(make([]byte, size)), octets(actual))
	})
}

// RFC 4556 Section 3.2.3.1.
func TestSharedSecret(t *testing.T) {
	t.Parallel()

	for _, tc := range groups() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			client, err := tc.have.GenerateKey()
			require.NoError(t, err)

			kdc, err := tc.have.GenerateKey()
			require.NoError(t, err)
			assert.NotEqual(t, client.PublicKey(), kdc.PublicKey())

			expected, err := kdc.SharedSecret(client.PublicKey())
			require.NoError(t, err)

			actual, err := client.SharedSecret(kdc.PublicKey())
			require.NoError(t, err)
			assert.Equal(t, expected, actual)
			assert.Len(t, actual, tc.have.Size())
		})
	}
}

func TestSharedSecretKeepsLeadingZeros(t *testing.T) {
	t.Parallel()

	// 2^(8*8) has all octets but one zero.
	key := Group14().privateKey([]byte{32})

	actual, err := key.SharedSecret([]byte{4})
	require.NoError(t, err)
	assert.Equal(t, append(append(make([]byte, 256-9), 1), make([]byte, 8)...), actual)
}

func TestSharedSecretRefusesAPublicKeyOutOfRange(t *testing.T) {
	t.Parallel()

	p := new(big.Int).SetBytes(Group14().Prime())
	offset := func(n int64) []byte { return new(big.Int).Add(p, big.NewInt(n)).Bytes() }

	testCases := []struct {
		name string
		have []byte
		err  error
	}{
		{name: "Empty", err: ErrInvalidPublicKey},
		{name: "Zero", have: make([]byte, 256), err: ErrInvalidPublicKey},
		{name: "One", have: []byte{1}, err: ErrInvalidPublicKey},
		{name: "Two", have: []byte{2}},
		{name: "TwoWithALongPadding", have: append(make([]byte, 300), 2)},
		{name: "PrimeMinusTwo", have: offset(-2)},
		{name: "PrimeMinusOne", have: offset(-1), err: ErrInvalidPublicKey},
		{name: "Prime", have: offset(0), err: ErrInvalidPublicKey},
		{name: "PrimePlusTwo", have: offset(2), err: ErrInvalidPublicKey},
		{name: "TooLong", have: append([]byte{1}, make([]byte, 256)...), err: ErrInvalidPublicKey},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			key, err := Group14().GenerateKey()
			require.NoError(t, err)

			_, err = key.SharedSecret(tc.have)
			assert.ErrorIs(t, err, tc.err)
		})
	}
}

func BenchmarkSharedSecret(b *testing.B) {
	for _, tc := range groups() {
		b.Run(tc.name, func(b *testing.B) {
			key, err := tc.have.GenerateKey()
			require.NoError(b, err)

			for b.Loop() {
				_, _ = key.SharedSecret(key.PublicKey())
			}
		})
	}
}

type groupCase struct {
	name string
	have *Group
	bits int
}

func groups() []groupCase {
	return []groupCase{
		{name: "Group2", have: Group2(), bits: 1024},
		{name: "Group14", have: Group14(), bits: 2048},
		{name: "Group16", have: Group16(), bits: 4096},
	}
}
