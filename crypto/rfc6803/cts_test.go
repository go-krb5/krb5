// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package rfc6803

import (
	"crypto/aes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/x/aescts"
)

// The mode is the one of RFC 3962, so with AES it has to give what the implementation for that does.
func TestCTSShouldMatchAESCTS(t *testing.T) {
	t.Parallel()

	key := []byte("0123456789abcdef")

	b, err := aes.NewCipher(key)
	require.NoError(t, err)

	plain := make([]byte, 100)
	for i := range plain {
		plain[i] = byte(i)
	}

	for n := aes.BlockSize; n <= len(plain); n++ {
		expectedIV, expected, err := aescts.Encrypt(key, make([]byte, aes.BlockSize), plain[:n])
		require.NoError(t, err)

		iv, c, err := encryptCTS(b, plain[:n])
		require.NoError(t, err)
		assert.Equal(t, expected, c, "%d octets", n)
		assert.Equal(t, expectedIV, iv, "%d octets", n)

		p, err := decryptCTS(b, c)
		require.NoError(t, err)
		assert.Equal(t, plain[:n], p, "%d octets", n)
		assert.Equal(t, expected, c, "the ciphertext of %d octets was changed", n)
	}
}

func TestCTSShouldRefuseLessThanABlock(t *testing.T) {
	t.Parallel()

	b, err := aes.NewCipher(make([]byte, 16))
	require.NoError(t, err)

	_, _, err = encryptCTS(b, make([]byte, 15))
	assert.EqualError(t, err, "plaintext is too short: 15 bytes, need at least 16")

	_, err = decryptCTS(b, make([]byte, 15))
	assert.EqualError(t, err, "ciphertext is too short: 15 bytes, need at least 16")
}
