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

const (
	testPassword = "foo"
	testKey      = "ac8e657f83df82beea5d43bdaf7800cc"
)

func TestStringToKey(t *testing.T) {
	t.Parallel()

	kb, err := StringToKey(testPassword)
	require.NoError(t, err)

	k := hex.EncodeToString(kb)
	assert.Equal(t, testKey, k)
}

func TestStringToKeyShouldEncodeThePasswordAsUTF16LE(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		password string
		key      string
	}{
		{"passwordvalue", "084768c373663b3bef1f6385883cf7ff"},
		{"pässwörd", "0553152250ac01adb4213cb9938663e4"},
		{"\U0001D11E", "78d54ecb6cc7c823f8b6d7acf67bf657"},
	}

	for _, tc := range testCases {
		t.Run(tc.password, func(t *testing.T) {
			t.Parallel()

			kb, err := StringToKey(tc.password)
			require.NoError(t, err)

			assert.Equal(t, tc.key, hex.EncodeToString(kb))
		})
	}
}

func TestStringToKeyShouldRefuseAPasswordThatIsNotUTF8(t *testing.T) {
	t.Parallel()

	_, err := StringToKey("p\xffssword")
	assert.Error(t, err)
}
