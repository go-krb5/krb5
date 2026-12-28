// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package types

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/iana"
	"github.com/go-krb5/krb5/test/testdata"
)

func TestUnmarshalEncryptedData(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name         string
		have         string
		expectedKVNO int
	}{
		{name: "PositiveKVNO", have: testdata.MarshaledKRB5enc_data, expectedKVNO: iana.PVNO},
		{name: "KVNOWithTheMostSignificantBitSet", have: testdata.MarshaledKRB5enc_dataMSBSetkvno, expectedKVNO: -16777216},
		{name: "KVNOOfMinusOne", have: testdata.MarshaledKRB5enc_dataKVNONegOne, expectedKVNO: -1},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var a EncryptedData

			b, err := hex.DecodeString(tc.have)
			require.NoError(t, err)

			require.NoError(t, a.Unmarshal(b))

			assert.Equal(t, testdata.TEST_ETYPE, a.EType)
			assert.Equal(t, tc.expectedKVNO, a.KVNO)
			assert.Equal(t, []byte(testdata.TEST_CIPHERTEXT), a.Cipher)
		})
	}
}

func TestUnmarshalEncryptionKey(t *testing.T) {
	t.Parallel()

	var a EncryptionKey

	b, err := hex.DecodeString(testdata.MarshaledKRB5keyblock)
	require.NoError(t, err)

	require.NoError(t, a.Unmarshal(b))

	assert.Equal(t, int32(1), a.KeyType)
	assert.Equal(t, []byte("12345678"), a.KeyValue)
}

func TestMarshalEncryptedData(t *testing.T) {
	t.Parallel()

	var a EncryptedData

	b, err := hex.DecodeString(testdata.MarshaledKRB5enc_data)
	require.NoError(t, err)

	require.NoError(t, a.Unmarshal(b))

	mb, err := a.Marshal()
	require.NoError(t, err)

	assert.Equal(t, b, mb)
}
