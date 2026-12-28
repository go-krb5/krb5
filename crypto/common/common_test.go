// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package common_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/crypto/common"
)

func TestVerifyChecksum(t *testing.T) {
	t.Parallel()

	var e crypto.Aes256CtsHmacSha96

	key, badKey := make([]byte, 32), make([]byte, 5)

	sum, err := common.GetChecksumHash([]byte("a message"), key, 1, e)
	require.NoError(t, err)

	testCases := []struct {
		name     string
		key      []byte
		checksum []byte
		message  string
		expected bool
	}{
		{name: "ShouldAcceptAGoodChecksum", key: key, checksum: sum, message: "a message", expected: true},
		{name: "ShouldRejectTheChecksumOfAnotherMessage", key: key, checksum: sum, message: "another message", expected: false},
		{name: "ShouldRejectAnEmptyChecksumWhenTheExpectedOneCannotBeComputed", key: badKey, checksum: []byte{}, message: "a message", expected: false},
		{name: "ShouldRejectANilChecksumWhenTheExpectedOneCannotBeComputed", key: badKey, checksum: nil, message: "a message", expected: false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.expected, common.VerifyChecksum(tc.key, tc.checksum, []byte(tc.message), 1, e))
		})
	}
}

func TestZeroPadShouldNotWriteToItsInput(t *testing.T) {
	t.Parallel()

	have := []byte{1, 2, 3, 4, 5, 6, 7, 8}

	actual, err := common.ZeroPad(have[:3], 8)

	require.NoError(t, err)
	assert.Equal(t, []byte{1, 2, 3, 0, 0, 0, 0, 0}, actual)
	assert.Equal(t, []byte{1, 2, 3, 4, 5, 6, 7, 8}, have)
}

func TestPadShouldRejectInvalidInput(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name      string
		have      []byte
		blockSize int
		expected  string
	}{
		{name: "BlockSize", have: []byte{1}, expected: "invalid message block size when padding"},
		{name: "Empty", blockSize: 8, expected: "data not valid to pad: Zero size"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := common.ZeroPad(tc.have, tc.blockSize)
			assert.EqualError(t, err, tc.expected)

			_, err = common.PKCS7Pad(tc.have, tc.blockSize)
			assert.EqualError(t, err, tc.expected)
		})
	}
}

func TestPKCS7PadShouldBeRemovedByPKCS7Unpad(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		have     []byte
		expected []byte
	}{
		{name: "PartialBlock", have: []byte{1, 2, 3}, expected: []byte{1, 2, 3, 5, 5, 5, 5, 5}},
		{name: "FullBlock", have: []byte{1, 2, 3, 4, 5, 6, 7, 8}, expected: []byte{1, 2, 3, 4, 5, 6, 7, 8, 8, 8, 8, 8, 8, 8, 8, 8}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			padded, err := common.PKCS7Pad(tc.have, 8)
			require.NoError(t, err)
			assert.Equal(t, tc.expected, padded)

			actual, err := common.PKCS7Unpad(padded, 8)
			require.NoError(t, err)
			assert.Equal(t, tc.have, actual)
		})
	}
}
