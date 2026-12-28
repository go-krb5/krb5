// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package messages

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/iana"
	"github.com/go-krb5/krb5/iana/addrtype"
	"github.com/go-krb5/krb5/iana/msgtype"
	"github.com/go-krb5/krb5/test/testdata"
	"github.com/go-krb5/krb5/types"
)

func TestUnmarshalKRBPriv(t *testing.T) {
	t.Parallel()

	tt := testdataTime(t)

	testCases := []struct {
		name     string
		have     string
		message  unmarshaler
		expected unmarshaler
	}{
		{
			name:    "KRBPriv",
			have:    testdata.MarshaledKRB5priv,
			message: &KRBPriv{},
			expected: &KRBPriv{
				PVNO:    iana.PVNO,
				MsgType: msgtype.KRB_PRIV,
				EncPart: testdataEncryptedData(),
			},
		},
		{
			name:    "EncKrbPrivPart",
			have:    testdata.MarshaledKRB5enc_priv_part,
			message: &EncKrbPrivPart{},
			expected: &EncKrbPrivPart{
				UserData:       []byte("krb5data"),
				Timestamp:      tt,
				Usec:           123456,
				SequenceNumber: 17,
				SAddress:       testdataHostAddress(),
				RAddress:       testdataHostAddress(),
			},
		},
		{
			name:    "EncKrbPrivPartOptionalsNULL",
			have:    testdata.MarshaledKRB5enc_priv_partOptionalsNULL,
			message: &EncKrbPrivPart{},
			expected: &EncKrbPrivPart{
				UserData: []byte("krb5data"),
				SAddress: testdataHostAddress(),
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			b, err := hex.DecodeString(tc.have)
			require.NoError(t, err)

			require.NoError(t, tc.message.Unmarshal(b))
			assert.Equal(t, tc.expected, tc.message)
		})
	}
}

func TestMarshalKRBPriv(t *testing.T) {
	t.Parallel()

	var a KRBPriv

	b, err := hex.DecodeString(testdata.MarshaledKRB5priv)
	require.NoError(t, err)

	require.NoError(t, a.Unmarshal(b))

	mb, err := a.Marshal()
	require.NoError(t, err)

	assert.Equal(t, b, mb)

	be, err := hex.DecodeString(testdata.MarshaledKRB5enc_priv_part)
	require.NoError(t, err)

	require.NoError(t, a.DecryptedEncPart.Unmarshal(be))

	mb, err = a.Marshal()
	require.NoError(t, err)

	assert.Equal(t, b, mb)
}

func TestKRBPrivEncryptEncPart(t *testing.T) {
	t.Parallel()

	var a KRBPriv

	b, err := hex.DecodeString(testdata.MarshaledKRB5priv)
	require.NoError(t, err)

	require.NoError(t, a.Unmarshal(b))

	b, err = hex.DecodeString(testdata.MarshaledKRB5enc_priv_part)
	require.NoError(t, err)

	require.NoError(t, a.DecryptedEncPart.Unmarshal(b))

	key := types.EncryptionKey{
		KeyType:  int32(18),
		KeyValue: []byte("12345678901234567890123456789012"),
	}

	require.NoError(t, a.EncryptEncPart(key))
}

func TestKRBPrivEncryptEncPartShouldOmitTheKeyVersion(t *testing.T) {
	t.Parallel()

	var a KRBPriv

	b, err := hex.DecodeString(testdata.MarshaledKRB5enc_priv_part)
	require.NoError(t, err)

	require.NoError(t, a.DecryptedEncPart.Unmarshal(b))

	a = NewKRBPriv(a.DecryptedEncPart)

	require.NoError(t, a.EncryptEncPart(types.EncryptionKey{
		KeyType:  int32(18),
		KeyValue: []byte("12345678901234567890123456789012"),
	}))
	assert.Zero(t, a.EncPart.KVNO)

	mb, err := a.Marshal()
	require.NoError(t, err)

	var m KRBPriv

	require.NoError(t, m.Unmarshal(mb))

	eb, err := asn1.Marshal(m.EncPart)
	require.NoError(t, err)

	var raw struct {
		EType  int           `asn1:"explicit,tag:0"`
		KVNO   asn1.RawValue `asn1:"explicit,optional,tag:1"`
		Cipher []byte        `asn1:"explicit,tag:2"`
	}

	_, err = asn1.Unmarshal(eb, &raw)
	require.NoError(t, err)
	assert.Empty(t, raw.KVNO.FullBytes)
}

func TestKRBPrivUnmarshalShouldNotAcceptADecryptedEncPart(t *testing.T) {
	t.Parallel()

	b, err := hex.DecodeString(testdata.MarshaledKRB5priv)
	require.NoError(t, err)

	forged, err := asn1.Marshal(EncKrbPrivPart{
		UserData: []byte("attacker supplied"),
		SAddress: types.HostAddress{AddrType: addrtype.IPv4, Address: []byte{127, 0, 0, 1}},
	}, asn1.WithMarshalSlicePreserveTypes(true), asn1.WithMarshalSliceAllowStrings(true))
	require.NoError(t, err)

	var k KRBPriv

	if err := k.Unmarshal(appendToSequence(t, b, forged)); err == nil {
		assert.Empty(t, k.DecryptedEncPart.UserData,
			"user data appended to the wire message became its decrypted part")
	}
}
