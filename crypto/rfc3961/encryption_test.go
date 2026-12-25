// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package rfc3961_test

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/crypto/rfc3961"
)

func TestDES3DeriveRandom(t *testing.T) {
	t.Parallel()

	var tests = []struct {
		name       string
		key        string
		usage      string
		expectedDR string
		expectedDK string
	}{
		{
			name:       "Test vector 1",
			key:        "dce06b1f64c857a11c3db57c51899b2cc1791008ce973b92",
			usage:      "0000000155",
			expectedDR: "935079d14490a75c3093c4a6e8c3b049c71e6ee705",
			expectedDK: "925179d04591a79b5d3192c4a7e9c289b049c71f6ee604cd",
		},
		{
			name:       "Test vector 2",
			key:        "5e13d31c70ef765746578531cb51c15bf11ca82c97cee9f2",
			usage:      "00000001aa",
			expectedDR: "9f58e5a047d894101c469845d67ae3c5249ed812f2",
			expectedDK: "9e58e5a146d9942a101c469845d67a20e3c4259ed913f207",
		},
		{
			name:       "kerberos usage",
			key:        "d3f8298ccb166438dcb9b93ee5a7629286a491f838f802fb",
			usage:      "kerberos",
			expectedDR: "2270db565d2a3d64cfbfdc5305d4f778a6de42d9da",
			expectedDK: "2370da575d2a3da864cebfdc5204d56df779a7df43d9da43",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var e crypto.Des3CbcSha1Kd

			key, err := hex.DecodeString(test.key)
			require.NoError(t, err)

			var usage []byte
			if test.usage == "kerberos" {
				usage = []byte("kerberos")
			} else {
				usage, _ = hex.DecodeString(test.usage)
			}

			// Test DR (derive-random) function.
			dr, err := e.DeriveRandom(key, usage)
			assert.NoError(t, err)
			assert.Equal(t, test.expectedDR, hex.EncodeToString(dr))

			// Test DK (derive-key) function.
			dk, err := e.DeriveKey(key, usage)
			require.NoError(t, err)

			assert.Equal(t, test.expectedDK, hex.EncodeToString(dk))
		})
	}
}

func TestDES3StringToKey(t *testing.T) {
	t.Parallel()

	var tests = []struct {
		name     string
		password string
		salt     string
		expected string
	}{
		{
			name:     "password @ ATHENA.MIT.EDUraeburn",
			password: "password",
			salt:     "ATHENA.MIT.EDUraeburn",
			expected: "850bb51358548cd05e86768c313e3bfef7511937dcf72c3e",
		},
		{
			name:     "potatoe @ WHITEHOUSE.GOVdanny",
			password: "potatoe",
			salt:     "WHITEHOUSE.GOVdanny",
			expected: "dfcd233dd0a43204ea6dc437fb15e061b02979c1f74f377a",
		},
		{
			name:     "penny @ EXAMPLE.COMbuckaroo",
			password: "penny",
			salt:     "EXAMPLE.COMbuckaroo",
			expected: "6d2fcdf2d6fbbc3ddcadb5da5710a23489b0d3b69d5d9d4a",
		},
		{
			name:     "UTF-8 eszett",
			password: "ß",
			salt:     "ATHENA.MIT.EDUJuri" + "š" + "i" + "ć",
			expected: "16d5a40e1ce3bacb61b9dce00470324c831973a7b952feb0",
		},
		{
			name:     "UTF-8 g-clef",
			password: "𝄞",
			salt:     "EXAMPLE.COMpianist",
			expected: "85763726585dbc1cce6ec43e1f751f07f1c4cbb098f40b19",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var e crypto.Des3CbcSha1Kd

			key, err := e.StringToKey(test.password, test.salt, "")
			require.NoError(t, err)

			assert.Equal(t, test.expected, hex.EncodeToString(key))
		})
	}
}

func TestDES3StringToKeyShouldRefuseAnEmptyPasswordAndSalt(t *testing.T) {
	t.Parallel()

	var e crypto.Des3CbcSha1Kd

	assert.NotPanics(t, func() {
		_, err := e.StringToKey("", "", "")
		assert.Error(t, err)
	})

	_, err := e.StringToKey("", "ATHENA.MIT.EDUraeburn", "")
	require.NoError(t, err)

	_, err = e.StringToKey("password", "", "")
	require.NoError(t, err)
}

func TestDES3EncryptDecryptData(t *testing.T) {
	t.Parallel()

	var tests = []struct {
		name        string
		key         string
		plaintext   string
		expectError bool
	}{
		{
			name:        "Empty plaintext",
			key:         "0123456789abcdef0123456789abcdef0123456789abcdef",
			plaintext:   "",
			expectError: true,
		},
		{
			name:      "8 byte plaintext (1 DES block)",
			key:       "0123456789abcdef0123456789abcdef0123456789abcdef",
			plaintext: "0123456789abcdef",
		},
		{
			name:      "16 byte plaintext (2 DES blocks)",
			key:       "0123456789abcdef0123456789abcdef0123456789abcdef",
			plaintext: "0123456789abcdef0123456789abcdef",
		},
		{
			name:      "24 byte plaintext (3 DES blocks)",
			key:       "fedcba9876543210fedcba9876543210fedcba9876543210",
			plaintext: "0123456789abcdef0123456789abcdef0123456789abcdef",
		},
		{
			name:      "Non-block-aligned plaintext (11 bytes)",
			key:       "0123456789abcdef0123456789abcdef0123456789abcdef",
			plaintext: "48656c6c6f20576f726c64",
		},
		{
			name:      "Single byte",
			key:       "fedcba9876543210fedcba9876543210fedcba9876543210",
			plaintext: "42",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var e crypto.Des3CbcSha1Kd

			key, err := hex.DecodeString(test.key)
			require.NoError(t, err)

			plaintext, err := hex.DecodeString(test.plaintext)
			require.NoError(t, err)

			_, ciphertext, err := rfc3961.DES3EncryptData(key, plaintext, &e)

			if test.expectError {
				assert.Error(t, err)
				return
			}

			require.NoError(t, err)

			decrypted, err := rfc3961.DES3DecryptData(key, ciphertext, &e)
			require.NoError(t, err)
			assert.Equal(t, plaintext, decrypted[:len(plaintext)])
		})
	}
}

func TestDES3EncryptDecryptMessage(t *testing.T) {
	t.Parallel()

	var tests = []struct {
		name      string
		key       string
		plaintext string
		usage     uint32
	}{
		{
			name:      "Empty message",
			key:       "0123456789abcdef0123456789abcdef0123456789abcdef",
			plaintext: "",
			usage:     2,
		},
		{
			name:      "Short message",
			key:       "0123456789abcdef0123456789abcdef0123456789abcdef",
			plaintext: "48656c6c6f000000",
			usage:     2,
		},
		{
			name:      "Block-sized message",
			key:       "0123456789abcdef0123456789abcdef0123456789abcdef",
			plaintext: "0123456789abcdef0123456789abcdef",
			usage:     2,
		},
		{
			name:      "Different usage value",
			key:       "0123456789abcdef0123456789abcdef0123456789abcdef",
			plaintext: "48656c6c6f20576f726c640000000000",
			usage:     3,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var e crypto.Des3CbcSha1Kd

			key, err := hex.DecodeString(test.key)
			require.NoError(t, err)

			plaintext, err := hex.DecodeString(test.plaintext)
			require.NoError(t, err)

			_, encryptedMessage, err := rfc3961.DES3EncryptMessage(key, plaintext, test.usage, &e)
			require.NoError(t, err)

			decryptedMessage, err := rfc3961.DES3DecryptMessage(key, encryptedMessage, test.usage, &e)
			require.NoError(t, err)

			assert.Equal(t, plaintext, decryptedMessage)
		})
	}
}

// Error handling tests.

func TestDES3EncryptData_InvalidKeySize(t *testing.T) {
	t.Parallel()

	var e crypto.Des3CbcSha1Kd

	wrongKey := make([]byte, 16)
	plaintext := []byte("test data")

	_, _, err := rfc3961.DES3EncryptData(wrongKey, plaintext, &e)

	assert.Error(t, err)
	assert.Contains(t, err.Error(), "incorrect keysize", "Error message should mention keysize")
}

func TestDES3DecryptData_InvalidKeySize(t *testing.T) {
	t.Parallel()

	var e crypto.Des3CbcSha1Kd

	wrongKey := make([]byte, 16)
	ciphertext := make([]byte, 24)

	_, err := rfc3961.DES3DecryptData(wrongKey, ciphertext, &e)

	assert.Error(t, err)
	assert.Contains(t, err.Error(), "incorrect keysize", "Error message should mention keysize")
}

func TestDES3DecryptMessage_InvalidCiphertextSize(t *testing.T) {
	t.Parallel()

	var e crypto.Des3CbcSha1Kd

	key := make([]byte, 24)
	fakeCiphertext := make([]byte, 48)
	testUsage := uint32(2)

	_, err := rfc3961.DES3DecryptMessage(key, fakeCiphertext, testUsage, &e)

	assert.Error(t, err)
	assert.Contains(t, err.Error(), "ciphertext is not a multiple of the block size",
		"Error message should mention invalid ciphertext size")
}

// TestDES3DecryptMessageShouldRejectAShortCiphertext covers the length guard, matching the one in rfc3962 and
// rfc8009: an EncryptedData shorter than a confounder plus an integrity hash cannot be an encrypted message, and
// slicing the hash off it used to index out of range.
func TestDES3DecryptMessageShouldRejectAShortCiphertext(t *testing.T) {
	t.Parallel()

	var e crypto.Des3CbcSha1Kd

	key := make([]byte, 24)

	for _, size := range []int{0, 1, 6, 20, 27} {
		assert.NotPanics(t, func() {
			_, err := rfc3961.DES3DecryptMessage(key, make([]byte, size), 2, &e)

			require.Error(t, err)
			assert.Contains(t, err.Error(), "ciphertext is too short to be an encrypted message")
		}, "a %d byte ciphertext must be an error, not a panic", size)
	}
}

// TestVerifyIntegrityShouldRejectAShortCiphertext covers the same exposure on the exported integrity check, which
// reads the trailing hash out of the ciphertext directly.
func TestVerifyIntegrityShouldRejectAShortCiphertext(t *testing.T) {
	t.Parallel()

	var e crypto.Des3CbcSha1Kd

	key := make([]byte, 24)

	for _, size := range []int{0, 1, 19} {
		assert.NotPanics(t, func() {
			assert.False(t, rfc3961.VerifyIntegrity(key, make([]byte, size), make([]byte, 8), 2, &e))
		}, "a %d byte ciphertext must verify false, not panic", size)
	}
}
