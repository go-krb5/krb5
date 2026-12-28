// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package pac

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/iana/chksumtype"
	"github.com/go-krb5/krb5/internal/fixture"
)

func TestPACSignatureDataUnmarshal(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name              string
		have              string
		expectedType      uint32
		expectedSignature string
		expectedZeroed    string
	}{
		{
			name:              "ServerSignature",
			have:              fixture.Read(t, "../test/fixtures/active-directory/server_signature.hex"),
			expectedType:      uint32(chksumtype.HMAC_SHA1_96_AES256),
			expectedSignature: "1e251d98d552be7df384f550",
			expectedZeroed:    "10000000000000000000000000000000",
		},
		{
			name:              "KDCSignature",
			have:              fixture.Read(t, "../test/fixtures/active-directory/kdc_signature.hex"),
			expectedType:      chksumtype.KERB_CHECKSUM_HMAC_MD5_UNSIGNED,
			expectedSignature: "340be28b48765d0519ee9346cf53d822",
			expectedZeroed:    "76ffffff00000000000000000000000000000000",
		},
		{
			name:              "CMACCamellia256Signature",
			have:              "12000000b1cc961bcb5585abd8d5ae4a2f3f7fea",
			expectedType:      uint32(chksumtype.CMAC_CAMELLIA256),
			expectedSignature: "b1cc961bcb5585abd8d5ae4a2f3f7fea",
			expectedZeroed:    "1200000000000000000000000000000000000000",
		},
		{
			name:              "UnknownSignatureType",
			have:              "ffffff7f0011223344556677",
			expectedType:      0x7fffffff,
			expectedSignature: "0011223344556677",
			expectedZeroed:    "ffffff7f0000000000000000",
		},
		{
			name:              "UnknownSignatureTypeOnly",
			have:              "ffffff7f",
			expectedType:      0x7fffffff,
			expectedSignature: "",
			expectedZeroed:    "ffffff7f",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			b, err := hex.DecodeString(tc.have)
			require.NoError(t, err)

			var k SignatureData

			bz, err := k.Unmarshal(b)
			require.NoError(t, err)

			assert.Equal(t, tc.expectedType, k.SignatureType)
			assert.Equal(t, tc.expectedSignature, hex.EncodeToString(k.Signature))
			assert.Equal(t, uint16(0), k.RODCIdentifier)
			assert.Equal(t, tc.expectedZeroed, hex.EncodeToString(bz))
		})
	}
}
