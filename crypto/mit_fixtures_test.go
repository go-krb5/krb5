// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/crypto/etype"
)

func TestStringToKeyShouldMatchMIT(t *testing.T) {
	restoreRegistries(t)

	RegisterDeprecatedDes3CbcSha1Kd()
	RegisterDeprecatedRC4HMAC()

	cases := loadMITStringToKey(t)
	require.NotEmpty(t, cases)

	for i, tc := range cases {
		t.Run(fmt.Sprintf("%d/%d/%q/%q/%s", i, tc.EType, tc.Password, tc.Salt, tc.Params), func(t *testing.T) {
			e, err := GetEType(tc.EType)
			require.NoError(t, err)

			params := tc.Params
			if params == "" {
				params = e.GetDefaultStringToKeyParams()
			}

			key, recovered, err := stringToKeyRecovered(e, tc.Password, tc.Salt, params)
			if recovered != nil {
				assert.Fail(t, "StringToKey panicked", "MIT: %s; panic: %v", tc.Error+tc.Key, recovered)

				return
			}

			if tc.Error != "" {
				assert.Error(t, err, "MIT: %s; derived %x", tc.Error, key)

				return
			}

			require.NoError(t, err)

			expected, err := hex.DecodeString(tc.Key)
			require.NoError(t, err)

			assert.Equal(t, expected, key)
		})
	}
}

type mitStringToKey struct {
	EType    int32  `json:"enctype"`
	Password string `json:"password"`
	Salt     string `json:"salt"`
	Params   string `json:"params"`
	Key      string `json:"key"`
	Error    string `json:"error"`
}

func stringToKeyRecovered(e etype.EType, secret, salt, params string) (key []byte, recovered any, err error) {
	defer func() {
		recovered = recover()
	}()

	key, err = e.StringToKey(secret, salt, params)

	return key, nil, err
}

func loadMITStringToKey(t *testing.T) []mitStringToKey {
	t.Helper()

	b, err := os.ReadFile("../test/testdata/mit/keytab.json")
	require.NoError(t, err)

	var fixture struct {
		StringToKey []mitStringToKey `json:"string_to_key"`
	}

	require.NoError(t, json.Unmarshal(b, &fixture))

	return fixture.StringToKey
}
