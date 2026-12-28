// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"encoding/hex"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/crypto/common"
	"github.com/go-krb5/krb5/crypto/rfc8009"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/types"
)

// TestAes256CtsHmacSha384192StringToKey handles test vectors from RFC 8009 Appendix A.
func TestAes256CtsHmacSha384192StringToKey(t *testing.T) {
	t.Parallel()

	r, err := hex.DecodeString("10DF9DD783E5BC8ACEA1730E74355F61")
	require.NoError(t, err)

	s := string(r)

	var (
		tests = []struct {
			iterations uint32
			phrase     string
			salt       string
			saltp      string
			key        string
		}{
			{32768, "password", s + "ATHENA.MIT.EDUraeburn", "6165733235362d6374732d686d61632d7368613338342d3139320010df9dd783e5bc8acea1730e74355f61415448454e412e4d49542e4544557261656275726e", "45bd806dbf6a833a9cffc1c94589a222367a79bc21c413718906e9f578a78467"},
		}
		e Aes256CtsHmacSha384192
	)

	for _, test := range tests {
		saltp := rfc8009.GetSaltP(test.salt, "aes256-cts-hmac-sha384-192")
		assert.Equal(t, test.saltp, hex.EncodeToString([]byte(saltp)))

		k, _ := e.StringToKey(test.phrase, test.salt, common.IterationsToS2Kparams(test.iterations))
		assert.Equal(t, test.key, hex.EncodeToString(k))
	}
}

// TestAes256CtsHmacSha384192DeriveKey handles test vectors from RFC 8009 Appendix A.
func TestAes256CtsHmacSha384192DeriveKey(t *testing.T) {
	t.Parallel()

	protocolBaseKey, err := hex.DecodeString("6d404d37faf79f9df0d33568d320669800eb4836472ea8a026d16b7182460c52")
	require.NoError(t, err)

	testUsage := uint32(2)

	e := &Aes256CtsHmacSha384192{}

	testCases := []struct {
		name     string
		have     []byte
		expected string
	}{
		{name: "Kc", have: common.GetUsageKc(testUsage), expected: "ef5718be86cc84963d8bbb5031e9f5c4ba41f28faf69e73d"},
		{name: "Ke", have: common.GetUsageKe(testUsage), expected: "56ab22bee63d82d7bc5227f6773f8ea7a5eb1c825160c38312980c442e5c7e49"},
		{name: "Ki", have: common.GetUsageKi(testUsage), expected: "69b16514e3cd8e56b82010d5c73012b622c4d00ffc23ed1f"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			k, err := e.DeriveKey(protocolBaseKey, tc.have)
			require.NoError(t, err)

			assert.Equal(t, tc.expected, hex.EncodeToString(k))
		})
	}
}

func TestAes256CtsHmacSha384192Crypto(t *testing.T) {
	t.Parallel()

	protocolBaseKey, err := hex.DecodeString("6d404d37faf79f9df0d33568d320669800eb4836472ea8a026d16b7182460c52")
	require.NoError(t, err)

	testUsage := uint32(2)

	e := &Aes256CtsHmacSha384192{}

	var (
		tests = []struct {
			plain      string
			confounder string
			ke         string
			ki         string
			encrypted  string
			hash       string
			cipher     string
		}{
			{"", "f764e9fa15c276478b2c7d0c4e5f58e4", "56ab22bee63d82d7bc5227f6773f8ea7a5eb1c825160c38312980c442e5c7e49", "69b16514e3cd8e56b82010d5c73012b622c4d00ffc23ed1f", "41f53fa5bfe7026d91faf9be959195a0", "58707273a96a40f0a01960621ac612748b9bbfbe7eb4ce3c", "41f53fa5bfe7026d91faf9be959195a058707273a96a40f0a01960621ac612748b9bbfbe7eb4ce3c"}, {"000102030405", "b80d3251c1f6471494256ffe712d0b9a", "56ab22bee63d82d7bc5227f6773f8ea7a5eb1c825160c38312980c442e5c7e49", "69b16514e3cd8e56b82010d5c73012b622c4d00ffc23ed1f", "4ed7b37c2bcac8f74f23c1cf07e62bc7b75fb3f637b9", "f559c7f664f69eab7b6092237526ea0d1f61cb20d69d10f2", "4ed7b37c2bcac8f74f23c1cf07e62bc7b75fb3f637b9f559c7f664f69eab7b6092237526ea0d1f61cb20d69d10f2"}, {"000102030405060708090a0b0c0d0e0f", "53bf8a0d105265d4e276428624ce5e63", "56ab22bee63d82d7bc5227f6773f8ea7a5eb1c825160c38312980c442e5c7e49", "69b16514e3cd8e56b82010d5c73012b622c4d00ffc23ed1f", "bc47ffec7998eb91e8115cf8d19dac4bbbe2e163e87dd37f49beca92027764f6", "8cf51f14d798c2273f35df574d1f932e40c4ff255b36a266", "bc47ffec7998eb91e8115cf8d19dac4bbbe2e163e87dd37f49beca92027764f68cf51f14d798c2273f35df574d1f932e40c4ff255b36a266"}, {"000102030405060708090a0b0c0d0e0f1011121314", "763e65367e864f02f55153c7e3b58af1", "56ab22bee63d82d7bc5227f6773f8ea7a5eb1c825160c38312980c442e5c7e49", "69b16514e3cd8e56b82010d5c73012b622c4d00ffc23ed1f", "40013e2df58e8751957d2878bcd2d6fe101ccfd556cb1eae79db3c3ee86429f2b2a602ac86", "fef6ecb647d6295fae077a1feb517508d2c16b4192e01f62", "40013e2df58e8751957d2878bcd2d6fe101ccfd556cb1eae79db3c3ee86429f2b2a602ac86fef6ecb647d6295fae077a1feb517508d2c16b4192e01f62"},
		}
	)

	for _, test := range tests {
		m, err := hex.DecodeString(test.plain)
		require.NoError(t, err)

		b, err := hex.DecodeString(test.encrypted)
		require.NoError(t, err)

		ke, err := hex.DecodeString(test.ke)
		require.NoError(t, err)

		cf, err := hex.DecodeString(test.confounder)
		require.NoError(t, err)

		ct, err := hex.DecodeString(test.cipher)
		require.NoError(t, err)

		cfm := slices.Concat(cf, m)

		_, c, err := e.EncryptData(ke, cfm)
		assert.NoError(t, err)

		assert.Equal(t, test.encrypted, hex.EncodeToString(c))

		p, err := e.DecryptData(ke, b)
		assert.NoError(t, err)

		p = p[e.GetConfounderByteSize():]

		assert.Equal(t, test.plain, hex.EncodeToString(p))

		assert.True(t, e.VerifyIntegrity(protocolBaseKey, ct, ct, testUsage))

		_, cm, err := e.EncryptMessage(protocolBaseKey, m, testUsage)
		assert.NoError(t, err)

		dm, err := e.DecryptMessage(protocolBaseKey, cm, testUsage)
		assert.NoError(t, err)

		assert.Equal(t, m, dm)

		ivz := make([]byte, e.GetConfounderByteSize())
		hm := slices.Concat(ivz, b)
		mac, _ := common.GetIntegrityHash(hm, protocolBaseKey, testUsage, e)

		assert.Equal(t, test.hash, hex.EncodeToString(mac))
	}
}

func TestAes256CtsHmacSha384192VerifyIntegrity(t *testing.T) {
	t.Parallel()

	protocolBaseKey, err := hex.DecodeString("6d404d37faf79f9df0d33568d320669800eb4836472ea8a026d16b7182460c52")
	require.NoError(t, err)

	testUsage := uint32(2)

	e := &Aes256CtsHmacSha384192{}

	testCases := []struct {
		name   string
		kc     string
		pt     string
		chksum string
	}{
		{"Vector1", "ef5718be86cc84963d8bbb5031e9f5c4ba41f28faf69e73d", "000102030405060708090a0b0c0d0e0f1011121314", "45ee791567eefca37f4ac1e0222de80d43c3bfa06699672a"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := hex.DecodeString(tc.pt)
			require.NoError(t, err)

			b, err := e.GetChecksumHash(protocolBaseKey, p, testUsage)
			assert.NoError(t, err)

			assert.Equal(t, tc.chksum, hex.EncodeToString(b))
		})
	}
}

func TestAes256CtsHmacSha384192KeySize(t *testing.T) {
	t.Parallel()

	var e Aes256CtsHmacSha384192

	assert.Equal(t, 32, e.GetKeyByteSize())
	assert.Equal(t, 256, e.GetKeySeedBitLength())
	assert.Equal(t, 192, e.GetHMACBitLength())
}

func TestAes256CtsHmacSha384192GeneratedKeyIsUsable(t *testing.T) {
	t.Parallel()

	e, err := GetEType(etypeID.AES256_CTS_HMAC_SHA384_192)
	require.NoError(t, err)

	k, err := types.GenerateEncryptionKey(e)
	require.NoError(t, err)
	require.Len(t, k.KeyValue, 32)

	message := []byte("the quick brown fox")

	_, ct, err := e.EncryptMessage(k.KeyValue, message, 2)
	require.NoError(t, err)

	pt, err := e.DecryptMessage(k.KeyValue, ct, 2)
	require.NoError(t, err)

	assert.Equal(t, message, pt)
}
