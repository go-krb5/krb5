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

	"github.com/go-krb5/krb5/iana"
	"github.com/go-krb5/krb5/iana/msgtype"
	"github.com/go-krb5/krb5/test/testdata"
	"github.com/go-krb5/krb5/types"
)

func TestUnmarshalAPRep(t *testing.T) {
	t.Parallel()

	tt := testdataTime(t)

	testCases := []struct {
		name     string
		have     string
		message  unmarshaler
		expected unmarshaler
	}{
		{
			name:    "APRep",
			have:    testdata.MarshaledKRB5ap_rep,
			message: &APRep{},
			expected: &APRep{
				PVNO:    iana.PVNO,
				MsgType: msgtype.KRB_AP_REP,
				EncPart: testdataEncryptedData(),
			},
		},
		{
			name:    "EncAPRepPart",
			have:    testdata.MarshaledKRB5ap_rep_enc_part,
			message: &EncAPRepPart{},
			expected: &EncAPRepPart{
				CTime:          tt,
				Cusec:          123456,
				Subkey:         types.EncryptionKey{KeyType: 1, KeyValue: []byte("12345678")},
				SequenceNumber: 17,
			},
		},
		{
			name:    "EncAPRepPartOptionalsNULL",
			have:    testdata.MarshaledKRB5ap_rep_enc_partOptionalsNULL,
			message: &EncAPRepPart{},
			expected: &EncAPRepPart{
				CTime: tt,
				Cusec: 123456,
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

func TestMarshalAPRep(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name    string
		have    string
		message marshaler
	}{
		{name: "APRep", have: testdata.MarshaledKRB5ap_rep, message: &APRep{}},
		{name: "EncAPRepPart", have: testdata.MarshaledKRB5ap_rep_enc_part, message: &EncAPRepPart{}},
		{name: "EncAPRepPartOptionalsNULL", have: testdata.MarshaledKRB5ap_rep_enc_partOptionalsNULL, message: &EncAPRepPart{}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			b, err := hex.DecodeString(tc.have)
			require.NoError(t, err)

			require.NoError(t, tc.message.Unmarshal(b))

			mb, err := tc.message.Marshal()
			require.NoError(t, err)

			assert.Equal(t, b, mb)
		})
	}
}
