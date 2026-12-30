// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package types

import (
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/iana"
	"github.com/go-krb5/krb5/internal/fixture"
)

func TestUnmarshalEncryptedData(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name         string
		have         string
		expectedKVNO int
	}{
		{name: "PositiveKVNO", have: fixture.ASN1(t, "enc_data"), expectedKVNO: iana.PVNO},
		{name: "KVNOWithTheMostSignificantBitSet", have: fixture.ASN1(t, "enc_data(MSB-set kvno)"), expectedKVNO: -16777216},
		{name: "KVNOOfMinusOne", have: fixture.ASN1(t, "enc_data(kvno=-1)"), expectedKVNO: -1},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var a EncryptedData

			b, err := hex.DecodeString(tc.have)
			require.NoError(t, err)

			require.NoError(t, a.Unmarshal(b))

			assert.Equal(t, testEType, a.EType)
			assert.Equal(t, tc.expectedKVNO, a.KVNO)
			assert.Equal(t, []byte(testCiphertext), a.Cipher)
		})
	}
}

func TestEncryptionKeyShouldNotPrintItsValue(t *testing.T) {
	t.Parallel()

	key := EncryptionKey{KeyType: 18, KeyValue: []byte{0xde, 0xad, 0xbe, 0xef}}

	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%x", "%X", "%o", "%b", "%c", "%U"} {
		t.Run(verb, func(t *testing.T) {
			t.Parallel()

			const expected = "encryption key of type 18 with 4 octets"

			assert.Equal(t, expected, fmt.Sprintf(verb, key))
			assert.Equal(t, expected, fmt.Sprintf(verb, &key))
			assert.Contains(t, fmt.Sprintf(verb, struct{ Key EncryptionKey }{Key: key}), expected)
		})
	}
}

func TestUnmarshalEncryptionKey(t *testing.T) {
	t.Parallel()

	var a EncryptionKey

	b, err := hex.DecodeString(fixture.ASN1(t, "keyblock"))
	require.NoError(t, err)

	require.NoError(t, a.Unmarshal(b))

	assert.Equal(t, int32(1), a.KeyType)
	assert.Equal(t, []byte("12345678"), a.KeyValue)
}

func TestMarshalEncryptedData(t *testing.T) {
	t.Parallel()

	var a EncryptedData

	b, err := hex.DecodeString(fixture.ASN1(t, "enc_data"))
	require.NoError(t, err)

	require.NoError(t, a.Unmarshal(b))

	mb, err := a.Marshal()
	require.NoError(t, err)

	assert.Equal(t, b, mb)
}
