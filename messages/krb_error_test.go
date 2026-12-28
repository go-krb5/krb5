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
	"github.com/go-krb5/krb5/iana/errorcode"
	"github.com/go-krb5/krb5/iana/msgtype"
	"github.com/go-krb5/krb5/test/testdata"
)

func TestUnmarshalMarshalKRBError(t *testing.T) {
	t.Parallel()

	tt := testdataTime(t)

	testCases := []struct {
		name     string
		have     string
		expected KRBError
	}{
		{
			name: "Full",
			have: testdata.MarshaledKRB5error,
			expected: KRBError{
				PVNO:      iana.PVNO,
				MsgType:   msgtype.KRB_ERROR,
				CTime:     tt,
				Cusec:     123456,
				STime:     tt,
				Susec:     123456,
				ErrorCode: errorcode.KRB_ERR_GENERIC,
				CRealm:    testdata.TEST_REALM,
				CName:     testdataPrincipalName(),
				Realm:     testdata.TEST_REALM,
				SName:     testdataPrincipalName(),
				EText:     "krb5data",
				EData:     []byte("krb5data"),
			},
		},
		{
			name: "OptionalsNULL",
			have: testdata.MarshaledKRB5errorOptionalsNULL,
			expected: KRBError{
				PVNO:      iana.PVNO,
				MsgType:   msgtype.KRB_ERROR,
				Cusec:     123456,
				STime:     tt,
				Susec:     123456,
				ErrorCode: errorcode.KRB_ERR_GENERIC,
				Realm:     testdata.TEST_REALM,
				SName:     testdataPrincipalName(),
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			b, err := hex.DecodeString(tc.have)
			require.NoError(t, err)

			var a KRBError

			require.NoError(t, a.Unmarshal(b))
			assert.Equal(t, tc.expected, a)

			mb, err := a.Marshal()
			require.NoError(t, err)

			assert.Equal(t, b, mb)
		})
	}
}
