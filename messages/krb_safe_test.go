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
	"github.com/go-krb5/krb5/internal/fixture"
	"github.com/go-krb5/krb5/types"
)

func TestUnmarshalKRBSafe(t *testing.T) {
	t.Parallel()

	tt := testdataTime(t)

	testCases := []struct {
		name     string
		have     string
		message  unmarshaler
		expected unmarshaler
	}{
		{
			name:    "Full",
			have:    fixture.ASN1(t, "safe"),
			message: &KRBSafe{},
			expected: &KRBSafe{
				PVNO:    iana.PVNO,
				MsgType: msgtype.KRB_SAFE,
				SafeBody: KRBSafeBody{
					UserData:       []byte("krb5data"),
					Timestamp:      tt,
					Usec:           123456,
					SequenceNumber: 17,
					SAddress:       testdataHostAddress(),
					RAddress:       testdataHostAddress(),
				},
				Cksum: types.Checksum{CksumType: 1, Checksum: []byte("1234")},
			},
		},
		{
			name:    "OptionalsNULL",
			have:    fixture.ASN1(t, "safe(optionals NULL)"),
			message: &KRBSafe{},
			expected: &KRBSafe{
				PVNO:    iana.PVNO,
				MsgType: msgtype.KRB_SAFE,
				SafeBody: KRBSafeBody{
					UserData: []byte("krb5data"),
					SAddress: testdataHostAddress(),
				},
				Cksum: types.Checksum{CksumType: 1, Checksum: []byte("1234")},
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
