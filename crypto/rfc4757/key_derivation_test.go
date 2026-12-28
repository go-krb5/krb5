// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package rfc4757

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStringToKey(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name        string
		have        string
		expected    string
		expectedErr string
	}{
		{name: "ShortASCII", have: testPassword, expected: testKey},
		{name: "ASCII", have: "passwordvalue", expected: "084768c373663b3bef1f6385883cf7ff"},
		{name: "ShouldEncodeAsUTF16LE", have: "pässwörd", expected: "0553152250ac01adb4213cb9938663e4"},
		{name: "ShouldEncodeASurrogatePair", have: "\U0001D11E", expected: "78d54ecb6cc7c823f8b6d7acf67bf657"},
		{name: "ShouldRefuseAPasswordThatIsNotUTF8", have: "p\xffssword", expectedErr: "rc4-hmac string-to-key requires a password that is valid UTF-8"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			kb, err := StringToKey(tc.have)

			if tc.expectedErr != "" {
				assert.EqualError(t, err, tc.expectedErr)

				return
			}

			require.NoError(t, err)

			assert.Equal(t, tc.expected, hex.EncodeToString(kb))
		})
	}
}
