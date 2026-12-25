// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/asn1tools"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/iana/patype"
	"github.com/go-krb5/krb5/types"
)

// RFC 4120 Section 5.2.7.5.
func TestGetKeyFromPasswordShouldUseTheEntryOfTheEncryptionType(t *testing.T) {
	cname := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "testuser")

	testCases := []struct {
		name     string
		have     types.ETypeInfo2
		etype    int32
		expected types.ETypeInfo2Entry
	}{
		{
			name:     "ShouldUseMatchingEntry",
			have:     types.ETypeInfo2{{EType: etypeID.AES128_CTS_HMAC_SHA1_96, Salt: "first"}, {EType: etypeID.AES256_CTS_HMAC_SHA1_96, Salt: "second"}},
			etype:    etypeID.AES256_CTS_HMAC_SHA1_96,
			expected: types.ETypeInfo2Entry{EType: etypeID.AES256_CTS_HMAC_SHA1_96, Salt: "second"},
		},
		{
			name:     "ShouldSayWhichOtherEntryWasUsed",
			have:     types.ETypeInfo2{{EType: 9999, Salt: "unsupported"}, {EType: etypeID.AES128_CTS_HMAC_SHA1_96, Salt: "first"}},
			etype:    etypeID.AES256_CTS_HMAC_SHA1_96,
			expected: types.ETypeInfo2Entry{EType: etypeID.AES128_CTS_HMAC_SHA1_96, Salt: "first"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			b, err := asn1tools.Marshal(tc.have)
			require.NoError(t, err)

			key, et, err := GetKeyFromPassword("password", cname, "TEST.GOKRB5", tc.etype, types.PADataSequence{{PADataType: patype.PA_ETYPE_INFO2, PADataValue: b}})
			require.NoError(t, err)

			expected, err := et.StringToKey("password", tc.expected.Salt, et.GetDefaultStringToKeyParams())
			require.NoError(t, err)

			assert.Equal(t, tc.expected.EType, et.GetETypeID())
			assert.Equal(t, types.EncryptionKey{KeyType: tc.expected.EType, KeyValue: expected}, key)
		})
	}
}

func TestGetKeyFromPasswordShouldNotMixEntries(t *testing.T) {
	cname := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "testuser")
	info := types.ETypeInfo{{EType: etypeID.AES128_CTS_HMAC_SHA1_96, Salt: []byte("first")}}

	testCases := []struct {
		name string
		have []any
	}{
		{"ShouldUseTheEncryptionTypeOfTheLaterEntry", []any{info, types.ETypeInfo2{{EType: etypeID.AES128_CTS_HMAC_SHA1_96, Salt: "first"}, {EType: etypeID.AES256_CTS_HMAC_SHA1_96, Salt: "second"}}}},
		{"ShouldNotKeepTheParametersOfAnEarlierEntry", []any{
			types.ETypeInfo2{{EType: etypeID.AES256_CTS_HMAC_SHA1_96, Salt: "first", S2KParams: []byte{0, 0, 0, 1}}},
			types.ETypeInfo2{{EType: etypeID.AES256_CTS_HMAC_SHA1_96, Salt: "second"}},
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var pas types.PADataSequence

			for _, have := range tc.have {
				b, err := asn1tools.Marshal(have)
				require.NoError(t, err)

				paType := patype.PA_ETYPE_INFO2
				if _, ok := have.(types.ETypeInfo); ok {
					paType = patype.PA_ETYPE_INFO
				}

				pas = append(pas, types.PAData{PADataType: paType, PADataValue: b})
			}

			key, et, err := GetKeyFromPassword("password", cname, "TEST.GOKRB5", etypeID.AES256_CTS_HMAC_SHA1_96, pas)
			require.NoError(t, err)
			require.Equal(t, etypeID.AES256_CTS_HMAC_SHA1_96, et.GetETypeID())

			expected, err := et.StringToKey("password", "second", et.GetDefaultStringToKeyParams())
			require.NoError(t, err)
			assert.Equal(t, types.EncryptionKey{KeyType: etypeID.AES256_CTS_HMAC_SHA1_96, KeyValue: expected}, key)
		})
	}
}

func TestPseudoRandomShouldRefuseKeys(t *testing.T) {
	testCases := []struct {
		name     string
		have     types.EncryptionKey
		expected string
	}{
		{"ShouldRefuseUnknownEncryptionType", types.EncryptionKey{KeyType: 9999}, "error getting encryption type"},
		{"ShouldRefuseKeyOfOtherLength", types.EncryptionKey{KeyType: etypeID.AES256_CTS_HMAC_SHA1_96, KeyValue: make([]byte, 16)}, "the key is 16 octets long, where encryption type 18 has 32"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := PseudoRandom(tc.have, []byte("input"))
			assert.ErrorContains(t, err, tc.expected)
		})
	}
}
