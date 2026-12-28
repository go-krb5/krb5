// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package camellia

import (
	"crypto/cipher"
	"encoding/binary"
	"math/bits"
	"strconv"
)

// KeySizeError is returned by [NewCipher] for a key of a length that is not supported.
type KeySizeError int

// Error implements error.
func (k KeySizeError) Error() string {
	return "camellia: invalid key size " + strconv.Itoa(int(k))
}

type block struct {
	enc, dec subkeys
}

// Names are those of RFC 3713 Section 2.2. Only the first 18 of k and 4 of ke are used with a key of 128 bits.
type subkeys struct {
	rounds int
	kw     [4]uint64
	k      [rounds256]uint64
	ke     [6]uint64
}

// NewCipher returns a [cipher.Block] for the key, which must be 16 or 32 bytes to select Camellia-128 or Camellia-256.
//
// ASVS v5.0.0-11.2.4: Neither the key schedule nor the cipher has a branch or a memory access that depends on a secret.
func NewCipher(key []byte) (cipher.Block, error) {
	b := &block{}

	switch len(key) {
	case keySize128:
		b.enc.expand128(key)
	case keySize256:
		b.enc.expand256(key)
	default:
		return nil, KeySizeError(len(key))
	}

	b.dec = b.enc.reversed()

	return b, nil
}

func (b *block) BlockSize() int { return BlockSize }

func (b *block) Encrypt(dst, src []byte) { b.enc.crypt(dst, src) }

func (b *block) Decrypt(dst, src []byte) { b.dec.crypt(dst, src) }

func (s *subkeys) crypt(dst, src []byte) {
	if len(src) < BlockSize {
		panic("camellia: input not full block")
	}

	if len(dst) < BlockSize {
		panic("camellia: output not full block")
	}

	d1 := binary.BigEndian.Uint64(src) ^ s.kw[0]
	d2 := binary.BigEndian.Uint64(src[8:]) ^ s.kw[1]

	for i := 0; i < s.rounds; i += 2 {
		if i > 0 && i%roundsPerGroup == 0 {
			d1 = fl(d1, s.ke[i/3-2])
			d2 = flInv(d2, s.ke[i/3-1])
		}

		d2 ^= f(d1, s.k[i])
		d1 ^= f(d2, s.k[i+1])
	}

	binary.BigEndian.PutUint64(dst, d2^s.kw[2])
	binary.BigEndian.PutUint64(dst[8:], d1^s.kw[3])
}

func (s *subkeys) expand128(key []byte) {
	kl := newWord128(key)
	ka, _ := intermediateKeys(kl, word128{})

	s.rounds = rounds128
	s.kw[0], s.kw[1] = kl.rotl(0)
	s.k[0], s.k[1] = ka.rotl(0)
	s.k[2], s.k[3] = kl.rotl(15)
	s.k[4], s.k[5] = ka.rotl(15)
	s.ke[0], s.ke[1] = ka.rotl(30)
	s.k[6], s.k[7] = kl.rotl(45)
	s.k[8], _ = ka.rotl(45)
	_, s.k[9] = kl.rotl(60)
	s.k[10], s.k[11] = ka.rotl(60)
	s.ke[2], s.ke[3] = kl.rotl(77)
	s.k[12], s.k[13] = kl.rotl(94)
	s.k[14], s.k[15] = ka.rotl(94)
	s.k[16], s.k[17] = kl.rotl(111)
	s.kw[2], s.kw[3] = ka.rotl(111)
}

func (s *subkeys) expand256(key []byte) {
	kl, kr := newWord128(key), newWord128(key[16:])
	ka, kb := intermediateKeys(kl, kr)

	s.rounds = rounds256
	s.kw[0], s.kw[1] = kl.rotl(0)
	s.k[0], s.k[1] = kb.rotl(0)
	s.k[2], s.k[3] = kr.rotl(15)
	s.k[4], s.k[5] = ka.rotl(15)
	s.ke[0], s.ke[1] = kr.rotl(30)
	s.k[6], s.k[7] = kb.rotl(30)
	s.k[8], s.k[9] = kl.rotl(45)
	s.k[10], s.k[11] = ka.rotl(45)
	s.ke[2], s.ke[3] = kl.rotl(60)
	s.k[12], s.k[13] = kr.rotl(60)
	s.k[14], s.k[15] = kb.rotl(60)
	s.k[16], s.k[17] = kl.rotl(77)
	s.ke[4], s.ke[5] = ka.rotl(77)
	s.k[18], s.k[19] = kr.rotl(94)
	s.k[20], s.k[21] = ka.rotl(94)
	s.k[22], s.k[23] = kl.rotl(111)
	s.kw[2], s.kw[3] = kb.rotl(111)
}

// Decryption is encryption with the subkeys in reverse order, RFC 3713 Section 2.3.3.
func (s *subkeys) reversed() subkeys {
	r := subkeys{rounds: s.rounds, kw: [4]uint64{s.kw[2], s.kw[3], s.kw[0], s.kw[1]}}

	for i := range s.rounds {
		r.k[i] = s.k[s.rounds-1-i]
	}

	n := s.rounds/3 - 2

	for i := range n {
		r.ke[i] = s.ke[n-1-i]
	}

	return r
}

func intermediateKeys(kl, kr word128) (ka, kb word128) {
	d1, d2 := kl.hi^kr.hi, kl.lo^kr.lo
	d2 ^= f(d1, sigma1)
	d1 ^= f(d2, sigma2)
	d1 ^= kl.hi
	d2 ^= kl.lo
	d2 ^= f(d1, sigma3)
	d1 ^= f(d2, sigma4)
	ka = word128{d1, d2}

	d1, d2 = ka.hi^kr.hi, ka.lo^kr.lo
	d2 ^= f(d1, sigma5)
	d1 ^= f(d2, sigma6)
	kb = word128{d1, d2}

	return ka, kb
}

type word128 struct {
	hi, lo uint64
}

func newWord128(b []byte) word128 {
	return word128{binary.BigEndian.Uint64(b), binary.BigEndian.Uint64(b[8:])}
}

func (w word128) rotl(n uint) (hi, lo uint64) {
	if n >= 64 {
		w.hi, w.lo = w.lo, w.hi
		n -= 64
	}

	return w.hi<<n | w.lo>>(64-n), w.lo<<n | w.hi>>(64-n)
}

// RFC 3713 Section 2.4.1.
func f(x, k uint64) uint64 {
	return p(s(x ^ k))
}

// The P-function of RFC 3713 Section 2.4.1, y1 to y8, as rotations of 32 bit words.
func p(x uint64) uint64 {
	l, r := uint32(x>>32), uint32(x) //nolint:gosec // G115: the two halves.

	l ^= bits.RotateLeft32(r, 8)
	r ^= bits.RotateLeft32(l, 16)
	l ^= bits.RotateLeft32(r, 24)
	r ^= bits.RotateLeft32(l, 24)

	return uint64(r)<<32 | uint64(l)
}

// RFC 3713 Section 2.4.2.
func fl(x, k uint64) uint64 {
	l, r := uint32(x>>32), uint32(x)   //nolint:gosec // G115: the two halves.
	kl, kr := uint32(k>>32), uint32(k) //nolint:gosec // G115: the two halves.

	r ^= bits.RotateLeft32(l&kl, 1)
	l ^= r | kr

	return uint64(l)<<32 | uint64(r)
}

// RFC 3713 Section 2.4.3.
func flInv(x, k uint64) uint64 {
	l, r := uint32(x>>32), uint32(x)   //nolint:gosec // G115: the two halves.
	kl, kr := uint32(k>>32), uint32(k) //nolint:gosec // G115: the two halves.

	l ^= r | kr
	r ^= bits.RotateLeft32(l&kl, 1)

	return uint64(l)<<32 | uint64(r)
}
