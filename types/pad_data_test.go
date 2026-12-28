// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package types

import (
	"encoding/hex"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/iana/patype"
	"github.com/go-krb5/krb5/internal/fixture"
)

func TestUnmarshalPADataSequence(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		have     string
		expected PADataSequence
	}{
		{
			name: "TwoEntries",
			have: fixture.ASN1(t, "padata_sequence"),
			expected: PADataSequence{
				{PADataType: patype.PA_SAM_RESPONSE, PADataValue: []byte(testPADataValue)},
				{PADataType: patype.PA_SAM_RESPONSE, PADataValue: []byte(testPADataValue)},
			},
		},
		{name: "Empty", have: fixture.ASN1(t, "padata_sequence(empty)"), expected: PADataSequence{}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var a PADataSequence

			b, err := hex.DecodeString(tc.have)
			require.NoError(t, err)

			require.NoError(t, a.Unmarshal(b))

			assert.Equal(t, tc.expected, a)
		})
	}
}

func TestUnmarshalPAEncTSEnc(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name         string
		have         string
		expectedUSec int
	}{
		{name: "WithMicroseconds", have: fixture.ASN1(t, "pa_enc_ts"), expectedUSec: 123456},
		{name: "WithoutMicroseconds", have: fixture.ASN1(t, "pa_enc_ts (no usec)"), expectedUSec: 0},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tt, _ := time.Parse(testTimeFormat, testTime)

			var a PAEncTSEnc

			b, err := hex.DecodeString(tc.have)
			require.NoError(t, err)

			require.NoError(t, a.Unmarshal(b))

			assert.Equal(t, tt, a.PATimestamp)
			assert.Equal(t, tc.expectedUSec, a.PAUSec)
		})
	}
}

func TestUnmarshalETypeInfo(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		have     string
		expected ETypeInfo
	}{
		{
			name: "ThreeEntries",
			have: fixture.ASN1(t, "etype_info"),
			expected: ETypeInfo{
				{EType: 0, Salt: []byte("Morton's #0")},
				{EType: 1},
				{EType: 2, Salt: []byte("Morton's #2")},
			},
		},
		{name: "OneEntry", have: fixture.ASN1(t, "etype_info(only 1)"), expected: ETypeInfo{{EType: 0, Salt: []byte("Morton's #0")}}},
		{name: "Empty", have: fixture.ASN1(t, "etype_info(no info)"), expected: ETypeInfo{}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var a ETypeInfo

			b, err := hex.DecodeString(tc.have)
			require.NoError(t, err)

			require.NoError(t, a.Unmarshal(b))

			assert.Equal(t, tc.expected, a)
		})
	}
}

func TestUnmarshalETypeInfo2(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		have     string
		expected ETypeInfo2
	}{
		{
			name: "ThreeEntries",
			have: fixture.ASN1(t, "etype_info2"),
			expected: ETypeInfo2{
				{EType: 0, Salt: "Morton's #0", S2KParams: []byte("s2k: 0")},
				{EType: 1, S2KParams: []byte("s2k: 1")},
				{EType: 2, Salt: "Morton's #2", S2KParams: []byte("s2k: 2")},
			},
		},
		{
			name:     "OneEntry",
			have:     fixture.ASN1(t, "etype_info2(only 1)"),
			expected: ETypeInfo2{{EType: 0, Salt: "Morton's #0", S2KParams: []byte("s2k: 0")}},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var a ETypeInfo2

			b, err := hex.DecodeString(tc.have)
			require.NoError(t, err)

			require.NoError(t, a.Unmarshal(b))

			assert.Equal(t, tc.expected, a)
		})
	}
}
