// SPDX-FileCopyrightText: 2018 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package pac

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/x/rpc/mstypes"

	"github.com/go-krb5/krb5/internal/fixture"
)

func TestPACClientClaimsInfoUnmarshal(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name          string
		have          string
		expectedCount uint32
		expected      []mstypes.ClaimEntry
	}{
		{
			name:          "String",
			have:          fixture.Read(t, "../test/fixtures/active-directory/client_claims_string.hex"),
			expectedCount: 1,
			expected: []mstypes.ClaimEntry{
				{ID: ClaimsEntryIDStr, Type: mstypes.ClaimTypeIDString, TypeString: mstypes.ClaimTypeString{ValueCount: 1, Value: []mstypes.LPWSTR{{Value: ClaimsEntryValueStr}}}},
			},
		},
		{
			name:          "MultiValueUInt64",
			have:          fixture.Read(t, "../test/fixtures/active-directory/client_claims_uint64s.hex"),
			expectedCount: 1,
			expected: []mstypes.ClaimEntry{
				{ID: ClaimsEntryIDUInt64, Type: mstypes.ClaimTypeIDUInt64, TypeUInt64: mstypes.ClaimTypeUInt64{ValueCount: 4, Value: []uint64{655369, 65543, 65542, 65536}}},
			},
		},
		{
			name:          "Int64",
			have:          fixture.Read(t, "../test/fixtures/active-directory/client_claims_int64.hex"),
			expectedCount: 1,
			expected: []mstypes.ClaimEntry{
				{ID: ClaimsEntryIDInt64, Type: mstypes.ClaimTypeIDInt64, TypeInt64: mstypes.ClaimTypeInt64{ValueCount: 1, Value: []int64{ClaimsEntryValueInt64}}},
			},
		},
		{
			name:          "MultiValueString",
			have:          fixture.Read(t, "../test/fixtures/active-directory/client_claims_strings.hex"),
			expectedCount: 1,
			expected: []mstypes.ClaimEntry{
				{ID: "ad://ext/otherIpPhone:88d5de9f6b4af985", Type: mstypes.ClaimTypeIDString, TypeString: mstypes.ClaimTypeString{ValueCount: 4, Value: []mstypes.LPWSTR{{Value: "str1"}, {Value: "str2"}, {Value: "str3"}, {Value: "str4"}}}},
			},
		},
		{
			name:          "MultiEntry",
			have:          fixture.Read(t, "../test/fixtures/active-directory/client_claims_entries.hex"),
			expectedCount: 2,
			expected: []mstypes.ClaimEntry{
				{ID: ClaimsEntryIDInt64, Type: mstypes.ClaimTypeIDInt64, TypeInt64: mstypes.ClaimTypeInt64{ValueCount: 1, Value: []int64{ClaimsEntryValueInt64}}},
				{ID: ClaimsEntryIDStr, Type: mstypes.ClaimTypeIDString, TypeString: mstypes.ClaimTypeString{ValueCount: 1, Value: []mstypes.LPWSTR{{Value: ClaimsEntryValueStr}}}},
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			b, err := hex.DecodeString(tc.have)
			require.NoError(t, err)

			var k ClientClaimsInfo

			require.NoError(t, k.Unmarshal(b))

			assert.Equal(t, uint32(1), k.ClaimsSet.ClaimsArrayCount)
			assert.Equal(t, mstypes.ClaimsSourceTypeAD, k.ClaimsSet.ClaimsArrays[0].ClaimsSourceType)
			assert.Equal(t, tc.expectedCount, k.ClaimsSet.ClaimsArrays[0].ClaimsCount)
			assert.Equal(t, tc.expected, k.ClaimsSet.ClaimsArrays[0].ClaimEntries)
			assert.Equal(t, mstypes.CompressionFormatNone, k.ClaimsSetMetadata.CompressionFormat)
		})
	}
}
