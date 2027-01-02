// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"math/bits"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/crypto/etype"
	"github.com/go-krb5/krb5/types"
)

// RFC 3961 Sections 3 and 6.3.
func TestGenerateEncryptionKey(t *testing.T) {
	testCases := []struct {
		name   string
		have   etype.EType
		parity bool
	}{
		{name: "AES128", have: Aes128CtsHmacSha96{}},
		{name: "AES256", have: Aes256CtsHmacSha96{}},
		{name: "AES128SHA2", have: Aes128CtsHmacSha256128{}},
		{name: "AES256SHA2", have: Aes256CtsHmacSha384192{}},
		{name: "Camellia128", have: Camellia128CtsCmac{}},
		{name: "Camellia256", have: Camellia256CtsCmac{}},
		{name: "RC4", have: RC4HMAC{}},
		{name: "DES3", have: Des3CbcSha1Kd{}, parity: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			key, err := types.GenerateEncryptionKey(tc.have)
			require.NoError(t, err)
			assert.Equal(t, tc.have.GetETypeID(), key.KeyType)
			assert.Len(t, key.KeyValue, tc.have.GetKeyByteSize())

			if !tc.parity {
				return
			}

			for _, b := range key.KeyValue {
				assert.Equal(t, 1, bits.OnesCount8(b)%2)
			}
		})
	}
}
