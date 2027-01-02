// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package spaketest is the side of the KDC in SPAKE pre-authentication, for tests. It shares nothing with the client
// but the curve.
package spaketest

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/go-krb5/x/edwards25519"

	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/types"
)

// Support is the message of a client that only has edwards25519, which is that of RFC 9588 Appendix C.
var Support = []byte{0xa0, 9, 0x30, 7, 0xa0, 5, 0x30, 3, 2, 1, 1}

// KDC is a KDC in one exchange with a client.
type KDC struct {
	// Key is the initial reply key.
	Key types.EncryptionKey

	// Group and Factor are what the challenge has. By default these are edwards25519 and SF-NONE.
	Group, Factor byte

	x          *edwards25519.Scalar
	transcript []byte
}

// Challenge returns the challenge. The support is the message of the client, or nil if it has sent none.
func (k *KDC) Challenge(t *testing.T, support []byte) []byte {
	t.Helper()

	seed := make([]byte, 64)
	_, _ = rand.Read(seed)

	var err error

	k.x, err = new(edwards25519.Scalar).SetUniformBytes(seed)
	require.NoError(t, err)

	_, w := k.secret(t)

	public := new(edwards25519.Point).ScalarBaseMult(k.x)
	public.MultByCofactor(public)
	public.Add(public, new(edwards25519.Point).ScalarMult(w, point(t, "d048032c6ea0b6d697ddc2e86bda85a33adac920f1bf18e1b0c6d166a5cecdaf")))

	b := Challenge(max(k.Group, 1), public.Bytes(), max(k.Factor, 1))
	k.transcript = hash(make([]byte, 32), support, b)

	return b
}

// Open verifies the response of the client to the request with the body, and returns the key of the reply, or false if
// the client has another key.
func (k *KDC) Open(t *testing.T, response, body []byte) (types.EncryptionKey, bool) {
	t.Helper()

	// The public key has 32 octets, and the encrypted factor fits in a length of one octet.
	require.Equal(t, []byte{0xa2, 0x30, 0xa0, 34, 4, 32}, []byte{response[0], response[2], response[4], response[5], response[6], response[7]})
	require.Equal(t, byte(0xa1), response[40])

	prf, w := k.secret(t)

	shared := point(t, hex.EncodeToString(response[8:40]))
	shared.Subtract(shared, new(edwards25519.Point).ScalarMult(w, point(t, "d3bfb518f44f3430f29d0c92af503865a1ed3281dc69b35dd868ba85f886c4ab")))
	shared.MultByCofactor(shared)
	shared.ScalarMult(k.x, shared)

	transcript := hash(k.transcript, response[8:40])

	derive := func(n byte) types.EncryptionKey {
		et, err := crypto.GetEType(k.Key.KeyType)
		require.NoError(t, err)

		var out []byte
		for block := byte(1); len(out) < et.GetKeySeedBitLength()/8; block++ {
			out = append(out, hash([]byte("SPAKEkey"), []byte{0, 0, 0, 1, 0, 0, 0, byte(k.Key.KeyType)}, prf, shared.Bytes(), transcript, body, []byte{0, 0, 0, n, block})...) //nolint:gosec // G115: the types of the tests are small.
		}

		key, err := crypto.CombineKeys(k.Key, types.EncryptionKey{KeyType: k.Key.KeyType, KeyValue: et.RandomToKey(out[:et.GetKeySeedBitLength()/8])}, "SPAKE", "keyderiv")
		require.NoError(t, err)

		return key
	}

	var ed types.EncryptedData

	require.NoError(t, ed.Unmarshal(response[42:]))
	require.Zero(t, ed.KVNO)

	factor, err := crypto.DecryptEncPart(ed, derive(1), 65)
	if err != nil {
		return types.EncryptionKey{}, false
	}

	require.Equal(t, []byte{0x30, 5, 0xa0, 3, 2, 1, 1}, factor)

	return derive(0), true
}

func (k *KDC) secret(t *testing.T) ([]byte, *edwards25519.Scalar) {
	t.Helper()

	prf, err := crypto.PRFPlus(k.Key, []byte("SPAKEsecret\x00\x00\x00\x01"), 32)
	require.NoError(t, err)

	w, err := new(edwards25519.Scalar).SetUniformBytes(slices.Concat(prf, make([]byte, 32)))
	require.NoError(t, err)

	return prf, w
}

// Challenge returns the encoding of a challenge.
func Challenge(group byte, public []byte, factor byte) []byte {
	key := slices.Concat([]byte{0xa0, 3, 2, 1, group, 0xa1, byte(len(public) + 2), 4, byte(len(public))}, public, []byte{0xa2, 9, 0x30, 7, 0x30, 5, 0xa0, 3, 2, 1, factor}) //nolint:gosec // G115: the keys are short.

	return slices.Concat([]byte{0xa1, byte(len(key) + 2), 0x30, byte(len(key))}, key) //nolint:gosec // G115: the keys are short.
}

func hash(parts ...[]byte) []byte {
	sum := sha256.Sum256(bytes.Join(parts, nil))

	return sum[:]
}

func point(t *testing.T, s string) *edwards25519.Point {
	t.Helper()

	b, err := hex.DecodeString(s)
	require.NoError(t, err)

	p, err := new(edwards25519.Point).SetBytes(b)
	require.NoError(t, err)

	return p
}
