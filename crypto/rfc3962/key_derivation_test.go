// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package rfc3962

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/crypto/common"
)

func TestS2KparamsToIterations(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name        string
		have        string
		expected    int64
		expectedErr string
	}{
		{name: "TheRFC3962DefaultOf4096", have: "00001000", expected: 4096},
		{name: "TheMinimumExpressibleCount", have: "00000001", expected: 1},
		{name: "TheMaximumAcceptedCount", have: common.IterationsToS2Kparams(common.MaxS2KIterations), expected: int64(common.MaxS2KIterations)},
		{name: "OnePastTheMaximum", have: common.IterationsToS2Kparams(common.MaxS2KIterations + 1), expectedErr: "which exceeds the maximum of"},
		{name: "ZeroMeansTwoToThe32", have: "00000000", expectedErr: "s2kparams requests 4294967296 iterations, which exceeds the maximum of"},
		{name: "NotEightHexDigits", have: "0000", expectedErr: "invalid s2kparams length"},
		{name: "NotEightCharacters", have: "four", expectedErr: "invalid s2kparams length"},
		{name: "NotHex", have: "zzzzzzzz", expectedErr: "invalid s2kparams, cannot decode string to bytes"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			i, err := S2KparamsToIterations(tc.have)

			if tc.expectedErr != "" {
				assert.ErrorContains(t, err, tc.expectedErr)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.expected, i)
		})
	}
}
