// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package asn1tools

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetLengthFromASN(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name                string
		have                []byte
		expected            int
		expectedLengthBytes int
	}{
		{name: "Nil", have: nil},
		{name: "Empty", have: []byte{}},
		{name: "TagWithoutLength", have: []byte{0x30}},
		{name: "LongFormWithoutLengthOctets", have: []byte{0x30, 0x82}},
		{name: "LongFormWithTruncatedLengthOctets", have: []byte{0x30, 0x84, 0x00, 0x01}},
		{name: "ShortForm", have: []byte{0x30, 0x05, 1, 2, 3, 4, 5}, expected: 5, expectedLengthBytes: 1},
		{name: "LongForm", have: append([]byte{0x30, 0x82, 0x01, 0x00}, make([]byte, 256)...), expected: 256, expectedLengthBytes: 3},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			require.NotPanics(t, func() {
				assert.Equal(t, tc.expected, GetLengthFromASN(tc.have))
			})

			require.NotPanics(t, func() {
				assert.Equal(t, tc.expectedLengthBytes, GetNumberBytesInLengthHeader(tc.have))
			})
		})
	}
}
