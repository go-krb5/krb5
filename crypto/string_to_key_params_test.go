// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/iana/patype"
	"github.com/go-krb5/krb5/types"
)

func TestGetKeyFromPasswordShouldDeriveWithTheStringToKeyParams(t *testing.T) {
	t.Parallel()

	const explicitParams = "00010000"

	iterations, err := hex.DecodeString(explicitParams)
	require.NoError(t, err)

	cname := types.PrincipalName{NameString: []string{s2kUser}}
	sha1Params := Aes256CtsHmacSha96{}.GetDefaultStringToKeyParams()
	sha384Params := Aes256CtsHmacSha384192{}.GetDefaultStringToKeyParams()

	require.NotEqual(t, explicitParams, sha384Params)

	testCases := []struct {
		name           string
		have           types.PADataSequence
		expectedEType  int32
		expectedSalt   string
		expectedParams string
	}{
		{
			name:           "ShouldUseTheDefaultOfTheChosenEType",
			have:           etypeInfoPAData(t, patype.PA_ETYPE_INFO2, types.ETypeInfo2{{EType: etypeID.AES256_CTS_HMAC_SHA384_192, Salt: s2kSalt}}),
			expectedEType:  etypeID.AES256_CTS_HMAC_SHA384_192,
			expectedSalt:   s2kSalt,
			expectedParams: sha384Params,
		},
		{
			// RFC 4120 Section 5.2.7.5 carries s2kparams for the KDC to state a count that is not the type's default.
			name:           "ShouldPreferExplicitS2KParamsOverTheDefault",
			have:           etypeInfoPAData(t, patype.PA_ETYPE_INFO2, types.ETypeInfo2{{EType: etypeID.AES256_CTS_HMAC_SHA384_192, Salt: s2kSalt, S2KParams: iterations}}),
			expectedEType:  etypeID.AES256_CTS_HMAC_SHA384_192,
			expectedSalt:   s2kSalt,
			expectedParams: explicitParams,
		},
		{
			name:           "ShouldUseTheDefaultOfTheChosenETypeThroughETypeInfo",
			have:           etypeInfoPAData(t, patype.PA_ETYPE_INFO, types.ETypeInfo{{EType: etypeID.AES256_CTS_HMAC_SHA384_192, Salt: []byte(s2kSalt)}}),
			expectedEType:  etypeID.AES256_CTS_HMAC_SHA384_192,
			expectedSalt:   s2kSalt,
			expectedParams: sha384Params,
		},
		{
			name:           "ShouldUseTheDefaultOfTheRequestedETypeWithoutPAData",
			have:           types.PADataSequence{},
			expectedEType:  etypeID.AES256_CTS_HMAC_SHA1_96,
			expectedSalt:   cname.GetSalt(s2kRealm),
			expectedParams: sha1Params,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			key, et, err := GetKeyFromPassword(s2kPassword, cname, s2kRealm, etypeID.AES256_CTS_HMAC_SHA1_96, tc.have)
			require.NoError(t, err)
			require.Equal(t, tc.expectedEType, et.GetETypeID())

			expected, err := et.StringToKey(s2kPassword, tc.expectedSalt, tc.expectedParams)
			require.NoError(t, err)

			assert.Equal(t, expected, key.KeyValue)
		})
	}
}

func TestGetKeyFromPasswordSaltsWithAUTF8Principal(t *testing.T) {
	t.Parallel()

	cname := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "jurišić")

	key, _, err := GetKeyFromPassword("passwordvalue", cname, "ATHENA.MIT.EDU", etypeID.AES256_CTS_HMAC_SHA1_96, nil)
	require.NoError(t, err)

	et, err := GetEType(etypeID.AES256_CTS_HMAC_SHA1_96)
	require.NoError(t, err)

	expected, err := et.StringToKey("passwordvalue", "ATHENA.MIT.EDUjurišić", et.GetDefaultStringToKeyParams())
	require.NoError(t, err)

	assert.Equal(t, expected, key.KeyValue)
}

func etypeInfoPAData(t *testing.T, paType int32, info any) types.PADataSequence {
	t.Helper()

	v, err := asn1.Marshal(info, asn1.WithMarshalSlicePreserveTypes(true), asn1.WithMarshalSliceAllowStrings(true))
	require.NoError(t, err)

	return types.PADataSequence{{PADataType: paType, PADataValue: v}}
}
