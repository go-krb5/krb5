// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/iana/etypeID"
)

func TestStringToKeyShouldRefuseIterationCountsBelowTheDefault(t *testing.T) {
	restoreRegistries(t)
	RegisterCamellia()

	for _, tc := range iterationCountTestCases() {
		e, err := GetEType(tc.etype)
		require.NoError(t, err)

		_, err = e.StringToKey("password", "ATHENA.MIT.EDUraeburn", tc.params)
		if tc.belowDefault {
			assert.Error(t, err, "%d %s", tc.etype, tc.params)
		} else {
			assert.NoError(t, err, "%d %s", tc.etype, tc.params)
		}
	}
}

func TestAllowIterationCountsBelowDefaultShouldAcceptCountsBelowTheDefault(t *testing.T) {
	AllowIterationCountsBelowDefault(true)

	t.Cleanup(func() {
		AllowIterationCountsBelowDefault(false)
	})

	restoreRegistries(t)
	RegisterCamellia()

	for _, tc := range iterationCountTestCases() {
		e, err := GetEType(tc.etype)
		require.NoError(t, err)

		_, err = e.StringToKey("password", "ATHENA.MIT.EDUraeburn", tc.params)
		assert.NoError(t, err, "%d %s", tc.etype, tc.params)
	}
}

type iterationCountTestCase struct {
	etype        int32
	params       string
	belowDefault bool
}

func iterationCountTestCases() []iterationCountTestCase {
	return []iterationCountTestCase{
		{etypeID.AES128_CTS_HMAC_SHA1_96, "00000001", true},
		{etypeID.AES256_CTS_HMAC_SHA1_96, "00000fff", true},
		{etypeID.AES256_CTS_HMAC_SHA1_96, "00001000", false},
		{etypeID.AES128_CTS_HMAC_SHA256_128, "00001000", true},
		{etypeID.AES256_CTS_HMAC_SHA384_192, "00007fff", true},
		{etypeID.AES128_CTS_HMAC_SHA256_128, "00008000", false},
		{etypeID.AES256_CTS_HMAC_SHA384_192, "00008001", false},
		{etypeID.CAMELLIA128_CTS_CMAC, "00007fff", true},
		{etypeID.CAMELLIA256_CTS_CMAC, "00008000", false},
	}
}
