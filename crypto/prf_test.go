// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/crypto/etype"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/types"
)

// RFC 6113 Appendix A.
func TestCombineKeys(t *testing.T) {
	restoreRegistries(t)
	RegisterDeprecatedDes3CbcSha1Kd()
	RegisterDeprecatedRC4HMAC()

	testCases := []struct {
		name     string
		have     etype.EType
		expected string
	}{
		{name: "AES128", have: Aes128CtsHmacSha96{}, expected: "97df97e4b798b29eb31ed7280287a92a"},
		{name: "AES256", have: Aes256CtsHmacSha96{}, expected: "4d6ca4e629785c1f01baf55e2e548566b9617ae3a96868c337cb93b5e72b1c7b"},
		{name: "DES3", have: &Des3CbcSha1Kd{}, expected: "e58f9eb643862c13ad38e529313462a7f73e62834fe54a01"},
		{name: "RC4", have: &RC4HMAC{}, expected: "24d7f6b6bae4e5c00d2082c5ebab3672"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			k1, k2 := stringKey(t, tc.have, "key1"), stringKey(t, tc.have, "key2")

			key, err := CombineKeys(k1, k2, "a", "b")
			require.NoError(t, err)
			assert.Equal(t, tc.have.GetETypeID(), key.KeyType)
			assert.Equal(t, tc.expected, hex.EncodeToString(key.KeyValue))
		})
	}
}

// RFC 6113 Section 5.1.
func TestCombineKeysOfDifferentTypes(t *testing.T) {
	k1, k2 := stringKey(t, Aes256CtsHmacSha96{}, "key1"), stringKey(t, Aes128CtsHmacSha96{}, "key2")

	key, err := CombineKeys(k1, k2, "a", "b")
	require.NoError(t, err)
	assert.Equal(t, etypeID.AES256_CTS_HMAC_SHA1_96, key.KeyType)
	assert.Len(t, key.KeyValue, 32)

	key, err = CombineKeys(k2, k1, "a", "b")
	require.NoError(t, err)
	assert.Equal(t, etypeID.AES128_CTS_HMAC_SHA1_96, key.KeyType)
	assert.Len(t, key.KeyValue, 16)
}

func TestCombineKeysRefusesAKeyItCannotUse(t *testing.T) {
	good := stringKey(t, Aes256CtsHmacSha96{}, "key1")

	testCases := []struct {
		name   string
		k1, k2 types.EncryptionKey
	}{
		{name: "UnknownTypeFirst", k1: types.EncryptionKey{KeyType: -1}, k2: good},
		{name: "UnknownTypeSecond", k1: good, k2: types.EncryptionKey{KeyType: -1}},
		{name: "ShortKey", k1: types.EncryptionKey{KeyType: good.KeyType, KeyValue: good.KeyValue[:16]}, k2: good},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := CombineKeys(tc.k1, tc.k2, "a", "b")
			assert.Error(t, err)
		})
	}
}

// RFC 6113 Section 5.1.
func TestPRFPlus(t *testing.T) {
	key := stringKey(t, Aes256CtsHmacSha96{}, "key1")

	first, err := PseudoRandom(key, []byte("\x01info"))
	require.NoError(t, err)

	second, err := PseudoRandom(key, []byte("\x02info"))
	require.NoError(t, err)

	actual, err := PRFPlus(key, []byte("info"), len(first)+3)
	require.NoError(t, err)
	assert.Equal(t, append(first, second[:3]...), actual)

	_, err = PRFPlus(key, []byte("info"), 255*len(first)+1)
	assert.Error(t, err)
}

func stringKey(t *testing.T, et etype.EType, s string) types.EncryptionKey {
	t.Helper()

	b, err := et.StringToKey(s, s, et.GetDefaultStringToKeyParams())
	require.NoError(t, err)

	return types.EncryptionKey{KeyType: et.GetETypeID(), KeyValue: b}
}
