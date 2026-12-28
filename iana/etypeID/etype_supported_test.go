// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package etypeID_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/go-krb5/krb5/iana/etypeID"
)

func TestETypeSupported(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		have     string
		expected int32
	}{
		{name: "Supported", have: "aes256-cts-hmac-sha1-96", expected: etypeID.AES256_CTS_HMAC_SHA1_96},
		{name: "SupportedWhenRegistered", have: "camellia256-cts-cmac", expected: etypeID.CAMELLIA256_CTS_CMAC},
		{name: "KnownButNotSupported", have: "des-cbc-crc"},
		{name: "Unknown", have: "rot13"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.expected, etypeID.ETypeSupported(tc.have))
		})
	}
}
