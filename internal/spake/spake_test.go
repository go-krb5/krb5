// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package spake

import (
	"encoding/hex"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/x/edwards25519"

	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/internal/spake/spaketest"
	"github.com/go-krb5/krb5/types"
)

// RFC 9588 Appendix C.
func TestRespondVectors(t *testing.T) {
	registerDeprecated(t)

	for _, tc := range vectors {
		t.Run(tc.name, func(t *testing.T) {
			key := types.EncryptionKey{KeyType: tc.etype, KeyValue: unhex(t, tc.key)}
			y := dividedByCofactor(t, tc.y)

			c, err := ParseChallenge(unhex(t, tc.challenge))
			require.NoError(t, err)
			assert.Equal(t, Edwards25519, c.Group)

			prf, w, err := secret(key)
			require.NoError(t, err)
			assert.Equal(t, tc.prf, hex.EncodeToString(prf))
			assert.Equal(t, tc.w, hex.EncodeToString(w.Bytes()))

			public, shared, err := exchange(w, y, c.publicKey)
			require.NoError(t, err)
			assert.Equal(t, tc.public, hex.EncodeToString(public))
			assert.Equal(t, tc.shared, hex.EncodeToString(shared))

			var support []byte

			if !tc.optimistic {
				support, err = NewSupport([]Group{Edwards25519})
				require.NoError(t, err)
				assert.Equal(t, spaketest.Support, support)
			}

			transcript := update(update(make([]byte, 32), support, c.encoded), public)
			assert.Equal(t, tc.transcript, hex.EncodeToString(transcript))

			d := derivation{key: key, input: slices.Concat(prf, shared, transcript, unhex(t, tc.body))}

			for n, expected := range tc.keys {
				actual, err := d.derive(uint32(n))
				require.NoError(t, err)
				assert.Equal(t, expected, hex.EncodeToString(actual.KeyValue))
			}

			message, replyKey, err := c.respond(key, support, unhex(t, tc.body), y)
			require.NoError(t, err)
			assert.Equal(t, tc.keys[0], hex.EncodeToString(replyKey.KeyValue))

			var ed types.EncryptedData

			require.NoError(t, ed.Unmarshal(message[42:]))

			factor, err := crypto.DecryptEncPart(ed, types.EncryptionKey{KeyType: tc.etype, KeyValue: unhex(t, tc.keys[1])}, keyusage.KEY_USAGE_SPAKE)
			require.NoError(t, err)
			assert.Equal(t, "3005a003020101", hex.EncodeToString(factor[:7]), "triple DES pads it")
		})
	}
}

// RFC 9588 Sections 4.3 and 4.6.
func TestRespondToAKDC(t *testing.T) {
	t.Parallel()

	body := []byte("the body of the request")

	testCases := []struct {
		name     string
		have     byte
		support  []byte
		other    []byte
		expected bool
	}{
		{name: "AfterSupport", support: spaketest.Support, expected: true},
		{name: "WithoutSupport", expected: true},
		{name: "AnotherKey", have: 1, support: spaketest.Support},
		{name: "AnotherSupport", support: spaketest.Support, other: []byte{0xa0, 12, 0x30, 10, 0xa0, 8, 0x30, 6, 2, 1, 1, 2, 1, 2}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			kdc := spaketest.KDC{Key: aesKey(0)}

			received := tc.support
			if tc.other != nil {
				received = tc.other
			}

			c, err := ParseChallenge(kdc.Challenge(t, received))
			require.NoError(t, err)

			first, replyKey, err := c.Respond(aesKey(tc.have), tc.support, body)
			require.NoError(t, err)

			second, _, err := c.Respond(aesKey(tc.have), tc.support, body)
			require.NoError(t, err)
			assert.NotEqual(t, first[8:40], second[8:40], "each response has a scalar of its own")

			actual, ok := kdc.Open(t, first, body)
			require.Equal(t, tc.expected, ok)

			if ok {
				assert.Equal(t, actual, replyKey)

				_, ok = kdc.Open(t, first, []byte("another body"))
				assert.False(t, ok)
			}
		})
	}
}

// RFC 9588 Section 10.1.
func TestSmallOrderPointOfTheKDC(t *testing.T) {
	t.Parallel()

	_, w, err := secret(aesKey(0))
	require.NoError(t, err)

	y := dividedByCofactor(t, vectors[0].y)
	kdc := spaketest.KDC{Key: aesKey(0)}

	c, err := ParseChallenge(kdc.Challenge(t, nil))
	require.NoError(t, err)

	point, err := new(edwards25519.Point).SetBytes(c.publicKey)
	require.NoError(t, err)

	small, err := new(edwards25519.Point).SetBytes(unhex(t, "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"))
	require.NoError(t, err)

	_, expected, err := exchange(w, y, c.publicKey)
	require.NoError(t, err)

	_, actual, err := exchange(w, y, point.Add(point, small).Bytes())
	require.NoError(t, err)
	assert.Equal(t, expected, actual)
}

func TestChallengeErrors(t *testing.T) {
	t.Parallel()

	kdc := spaketest.KDC{Key: aesKey(0)}
	valid := kdc.Challenge(t, nil)

	testCases := []struct {
		name     string
		have     []byte
		key      types.EncryptionKey
		expected string
	}{
		{name: "Empty", expected: "error unmarshaling the SPAKE message"},
		{name: "Truncated", have: valid[:20], expected: "error unmarshaling the SPAKE message"},
		{name: "TrailingData", have: append(slices.Clone(valid), 0), expected: errNotChallenge.Error()},
		{name: "Support", have: spaketest.Support, expected: errNotChallenge.Error()},
		// RFC 9588 Section 4.4.
		{name: "EncryptedData", have: []byte{0xa3, 2, 0x30, 0}, expected: errNotChallenge.Error()},
		{name: "NothingInside", have: []byte{0xa1, 2, 0x30, 0}, expected: "error unmarshaling the SPAKE challenge"},
		{name: "TrailingDataInside", have: append([]byte{0xa1, valid[1] + 2}, append(slices.Clone(valid[2:]), 5, 0)...), expected: errNotChallenge.Error()},
		{name: "SecondFactor", have: spaketest.Challenge(1, make([]byte, 32), 2), expected: errSecondFactor.Error()},
		// RFC 9588 Section 10.1.
		{name: "NotOnTheCurve", have: spaketest.Challenge(1, append([]byte{2}, make([]byte, 31)...), 1), expected: "the public key of the KDC is not valid"},
		{name: "ShortPublicKey", have: spaketest.Challenge(1, make([]byte, 31), 1), expected: "the public key of the KDC is not valid"},
		{name: "UnknownEncryptionType", have: valid, key: types.EncryptionKey{KeyType: 99}, expected: "error deriving the SPAKE secret"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			key := tc.key
			if key.KeyType == 0 {
				key = aesKey(0)
			}

			c, err := ParseChallenge(tc.have)
			if err == nil {
				_, _, err = c.Respond(key, nil, nil)
			}

			assert.ErrorContains(t, err, tc.expected)
		})
	}
}

func TestGroups(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		have     []string
		expected []Group
	}{
		{name: "None"},
		{name: "Default", have: []string{"edwards25519"}, expected: []Group{Edwards25519}},
		{name: "AnyCase", have: []string{"Edwards25519"}, expected: []Group{Edwards25519}},
		{name: "OthersAreIgnored", have: []string{"P-256", "edwards25519", "edwards25519", "P-521"}, expected: []Group{Edwards25519}},
		{name: "OnlyOthers", have: []string{"P-256"}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.expected, Groups(tc.have))
		})
	}
}

func FuzzParseChallenge(f *testing.F) {
	for _, v := range vectors {
		b, err := hex.DecodeString(v.challenge)
		require.NoError(f, err)
		f.Add(b)
	}

	f.Fuzz(func(t *testing.T, b []byte) {
		if c, err := ParseChallenge(b); err == nil {
			_, _, _ = c.Respond(aesKey(0), nil, nil)
		}
	})
}

func registerDeprecated(t *testing.T) {
	t.Helper()

	crypto.RegisterDeprecatedDes3CbcSha1Kd()
	crypto.RegisterDeprecatedRC4HMAC()

	t.Cleanup(func() {
		crypto.DeleteEType(etypeID.DES3_CBC_SHA1_KD)
		crypto.DeleteEType(etypeID.RC4_HMAC)
	})
}

func aesKey(b byte) types.EncryptionKey {
	return types.EncryptionKey{KeyType: etypeID.AES256_CTS_HMAC_SHA1_96, KeyValue: append(make([]byte, 31), b)}
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()

	b, err := hex.DecodeString(s)
	require.NoError(t, err)

	return b
}

func dividedByCofactor(t *testing.T, s string) *edwards25519.Scalar {
	t.Helper()

	b := unhex(t, s)
	require.Zero(t, b[0]&7)

	for i := range b {
		b[i] >>= 3

		if i < len(b)-1 {
			b[i] |= b[i+1] << 5
		}
	}

	y, err := new(edwards25519.Scalar).SetCanonicalBytes(b)
	require.NoError(t, err)

	return y
}
