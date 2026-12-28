// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package cmac

import (
	"crypto/aes"
	"crypto/des" //nolint:gosec // G502: a cipher with another block size.
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestMAC has the test vectors of RFC 4493 Section 4, which are for AES. Those of RFC 6803 are in the tests of the
// encryption types.
func TestMAC(t *testing.T) {
	t.Parallel()

	key, err := hex.DecodeString("2b7e151628aed2a6abf7158809cf4f3c")
	require.NoError(t, err)

	m, err := hex.DecodeString("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710")
	require.NoError(t, err)

	b, err := aes.NewCipher(key)
	require.NoError(t, err)

	c := New(b)

	testCases := []struct {
		name     string
		length   int
		expected string
	}{
		{"Empty", 0, "bb1d6929e95937287fa37d129b756746"},
		{"OneBlock", 16, "070a16b46b4d4144f79bdd9dd04a287c"},
		{"IncompleteLastBlock", 40, "dfa66747de9ae63030ca32611497c827"},
		{"CompleteLastBlock", 64, "51f0bebf7e3b9d92fc49741779363cfe"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.expected, hex.EncodeToString(c.MAC(m[:tc.length])))
		})
	}
}

func TestNewShouldPanicWithAnotherBlockSize(t *testing.T) {
	t.Parallel()

	b, err := des.NewCipher(make([]byte, 8)) //nolint:gosec // G405: a cipher with another block size.
	require.NoError(t, err)

	assert.Panics(t, func() { New(b) })
}
