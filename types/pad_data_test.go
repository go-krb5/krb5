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
	"github.com/go-krb5/krb5/test/testdata"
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
			have: testdata.MarshaledKRB5padata_sequence,
			expected: PADataSequence{
				{PADataType: patype.PA_SAM_RESPONSE, PADataValue: []byte(testdata.TEST_PADATA_VALUE)},
				{PADataType: patype.PA_SAM_RESPONSE, PADataValue: []byte(testdata.TEST_PADATA_VALUE)},
			},
		},
		{name: "Empty", have: testdata.MarshaledKRB5padataSequenceEmpty, expected: PADataSequence{}},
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
		{name: "WithMicroseconds", have: testdata.MarshaledKRB5pa_enc_ts, expectedUSec: 123456},
		{name: "WithoutMicroseconds", have: testdata.MarshaledKRB5pa_enc_tsNoUsec, expectedUSec: 0},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tt, _ := time.Parse(testdata.TEST_TIME_FORMAT, testdata.TEST_TIME)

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
			have: testdata.MarshaledKRB5etype_info,
			expected: ETypeInfo{
				{EType: 0, Salt: []byte("Morton's #0")},
				{EType: 1},
				{EType: 2, Salt: []byte("Morton's #2")},
			},
		},
		{name: "OneEntry", have: testdata.MarshaledKRB5etype_infoOnly1, expected: ETypeInfo{{EType: 0, Salt: []byte("Morton's #0")}}},
		{name: "Empty", have: testdata.MarshaledKRB5etype_infoNoInfo, expected: ETypeInfo{}},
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
			have: testdata.MarshaledKRB5etype_info2,
			expected: ETypeInfo2{
				{EType: 0, Salt: "Morton's #0", S2KParams: []byte("s2k: 0")},
				{EType: 1, S2KParams: []byte("s2k: 1")},
				{EType: 2, Salt: "Morton's #2", S2KParams: []byte("s2k: 2")},
			},
		},
		{
			name:     "OneEntry",
			have:     testdata.MarshaledKRB5etype_info2Only1,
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
