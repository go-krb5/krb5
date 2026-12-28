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
