// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/crypto/common"
	"github.com/go-krb5/krb5/crypto/etype"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/types"
)

// The tests that say so have the test vectors of RFC 6803 Section 10: https://www.rfc-editor.org/rfc/rfc6803#section-10

// TestCamelliaStringToKey has test vectors of RFC 6803. Most have fewer iterations than AllowIterationCountsBelowDefault
// permits without being set, so this doesn't run in parallel.
func TestCamelliaStringToKey(t *testing.T) {
	AllowIterationCountsBelowDefault(true)
	t.Cleanup(func() { AllowIterationCountsBelowDefault(false) })

	testCases := []struct {
		iterations               uint32
		phrase, salt             string
		expected128, expected256 string
	}{
		{1, "password", "ATHENA.MIT.EDUraeburn", "57d0297298ffd9d35de5a47fb4bde24b", "b9d6828b2056b7be656d88a123b1fac68214ac2b727ecf5f69afe0c4df2a6d2c"},
		{2, "password", "ATHENA.MIT.EDUraeburn", "73f1b53aa0f310f93b1de8ccaa0cb152", "83fc5866e5f8f4c6f38663c65c87549f342bc47ed394dc9d3cd4d163ade375e3"},
		{1200, "password", "ATHENA.MIT.EDUraeburn", "8e571145452855575fd916e7b04487aa", "77f421a6f25e138395e837e5d85d385b4c1bfd772e112cd9208ce72a530b15e6"},
		{5, "password", "\x12\x34\x56\x78\x78\x56\x34\x12", "00498fd916bfc1c2b1031c170801b381", "11083a00bdfe6a41b2f19716d6202f0afa94289afe8b27a049bd28b1d76c389a"},
		{1200, strings.Repeat("X", 64), "pass phrase equals block size", "8bf6c3ef709b981dbb585d086843be05", "119fe2a1cb0b1be010b9067a73db63ed4665b4e53a98d178035dcfe843a6b9b0"},
		{1200, strings.Repeat("X", 65), "pass phrase exceeds block size", "5752ac8d6ad1ccfe8430b312871c2f74", "614d5dfc0ba6d390b412b89ae4d5b088b612b316510994679ddb4383c7126ddf"},
		{50, "\xf0\x9d\x84\x9e", "EXAMPLE.COMpianist", "cc75c7fd260f1c1658011fcc0d560616", "163b768c6db148b4eec7163df5aed70e206b68cec078bc069ed68a7ed36b1ecc"},
	}

	for i, tc := range testCases {
		for _, e := range camelliaETypes() {
			t.Run(fmt.Sprintf("Vector%d/%d", i+1, e.GetETypeID()), func(t *testing.T) {
				expected := tc.expected128
				if e.GetKeyByteSize() == 32 {
					expected = tc.expected256
				}

				k, err := e.StringToKey(tc.phrase, tc.salt, common.IterationsToS2Kparams(tc.iterations))
				require.NoError(t, err)
				assert.Equal(t, expected, hex.EncodeToString(k))
			})
		}
	}
}

// TestCamelliaDeriveKey has test vectors of RFC 6803.
func TestCamelliaDeriveKey(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		e                       etype.EType
		key, constant, expected string
	}{
		{Camellia128CtsCmac{}, "57d0297298ffd9d35de5a47fb4bde24b", "0000000299", "d155775a209d05f02b38d42a389e5a56"},
		{Camellia128CtsCmac{}, "57d0297298ffd9d35de5a47fb4bde24b", "00000002aa", "64df83f85a532f17577d8c37035796ab"},
		{Camellia128CtsCmac{}, "57d0297298ffd9d35de5a47fb4bde24b", "0000000255", "3e4fbdf30fb8259c425cb6c96f1f4635"},
		{Camellia256CtsCmac{}, "b9d6828b2056b7be656d88a123b1fac68214ac2b727ecf5f69afe0c4df2a6d2c", "0000000299", "e467f9a9552bc7d3155a6220af9c19220eeed4ff78b0d1e6a1544991461a9e50"},
		{Camellia256CtsCmac{}, "b9d6828b2056b7be656d88a123b1fac68214ac2b727ecf5f69afe0c4df2a6d2c", "00000002aa", "412aefc362a7285fc3966c6a5181e7605ae675235b6d549fbfc9ab6630a4c604"},
		{Camellia256CtsCmac{}, "b9d6828b2056b7be656d88a123b1fac68214ac2b727ecf5f69afe0c4df2a6d2c", "0000000255", "fa624fa0e523993fa388aefdc67e67ebcd8c08e8a0246b1d73b0d1dd9fc582b0"},
	}

	for _, tc := range testCases {
		k, err := tc.e.DeriveKey(unhex(t, tc.key), unhex(t, tc.constant))
		require.NoError(t, err)
		assert.Equal(t, tc.expected, hex.EncodeToString(k))
	}
}

// TestCamelliaDecryptMessage has test vectors of RFC 6803. The ciphertext can only be made from the confounder, which
// EncryptMessage doesn't take, so that is checked against its two parts.
func TestCamelliaDecryptMessage(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		e                           etype.EType
		usage                       uint32
		plain                       string
		key, confounder, ciphertext string
	}{
		{Camellia128CtsCmac{}, 0, "", "1dc46a8d763f4f93742bcba3387576c3", "b69822a19a6b09c0ebc8557d1f1b6c0a", "c466f1871069921edb7c6fde244a52db0ba10edc197bdb8006658ca3ccce6eb8"},
		{Camellia128CtsCmac{}, 1, "1", "5027bc231d0f3a9d23333f1ca6fdbe7c", "6f2fc3c2a166fd8898967a83de9596d9", "842d21fd950311c0dd464a3f4be8d6da88a56d559c9b47d3f9a85067af661559b8"},
		{Camellia128CtsCmac{}, 2, "9 bytesss", "a1bb61e805f9ba6dde8fdbddc05cdea0", "a5b4a71e077aeef93c8763c18fdb1f10", "619ff072e36286ff0a28deb3a352ec0d0edf5c5160d663c901758ccf9d1ed33d71db8f23aabf8348a0"},
		{Camellia128CtsCmac{}, 3, "13 bytes byte", "2ca27a5faf5532244506434e1cef6676", "19fee40d810c524b5b22f01874c693da", "b8eca3167ae6315512e59f98a7c500205e5f63ff3bb389af1c41a21d640d8615c9ed3fbeb05ab6acb67689b5ea"},
		{Camellia128CtsCmac{}, 4, "30 bytes bytes bytes bytes byt", "7824f8c16f83ff354c6bf7515b973f43", "ca7a7ab4be192dabd603506db19c39e2", "a26a3905a4ffd5816b7b1e27380d08090c8ec1f304496e1abdcd2bdcd1dffc660989e117a713ddbb57a4146c1587cba4356665591d2240282f5842b105a5"},
		{Camellia256CtsCmac{}, 0, "", "b61c86cc4e5d2757545ad423399fb7031ecab913cbb900bd7a3c6dd8bf92015b", "3cbbd2b45917941067f96599bb98926c", "03886d03310b47a6d8f06d7b94d1dd837ecce315ef652aff620859d94a259266"},
		{Camellia256CtsCmac{}, 1, "1", "1b97fe0a190e2021eb30753e1b6e1e77b0754b1d684610355864104963463833", "def487fcebe6de6346d4da4521bba2d2", "2c9c1570133c99bf6a34bc1b0212002fd194338749db4135497a347cfcd9d18a12"},
		{Camellia256CtsCmac{}, 2, "9 bytesss", "32164c5b434d1d1538e4cfd9be8040fe8c4ac7acc4b93d3314d2133668147a05", "ad4ff904d34e555384b14100fc465f88", "9c6de75f812de7ed0d28b2963557a115640998275b0af5152709913ff52a2a9c8e63b872f92e64c839"},
		{Camellia256CtsCmac{}, 3, "13 bytes byte", "b038b132cd8e06612267fab7170066d88aeccba0b744bfc60dc89bca182d0715", "cf9bca6df1144e0c0af9b8f34c90d514", "eeec85a9813cdc536772ab9b42defc5706f726e975dde05a87eb5406ea324ca185c9986b42aabe794b84821bee"},
		{Camellia256CtsCmac{}, 4, "30 bytes bytes bytes bytes byt", "ccfcd349bf4c6677e86e4b02b8eab924a546ac731cf9bf6989b996e7d6bfbba7", "644def38da35007275878d216855e228", "0e44680985855f2d1f1812529ca83bfd8e349de6fd9ada0baaa048d68e265febf34ad1255a344999ad37146887a6c6845731ac7f46376a0504cd06571474"},
	}

	for i, tc := range testCases {
		t.Run(fmt.Sprintf("Vector%d", i+1), func(t *testing.T) {
			t.Parallel()

			key, ct := unhex(t, tc.key), unhex(t, tc.ciphertext)

			plain, err := tc.e.DecryptMessage(key, ct, tc.usage)
			require.NoError(t, err)
			assert.Equal(t, tc.plain, string(plain))

			ke, err := tc.e.DeriveKey(key, common.GetUsageKe(tc.usage))
			require.NoError(t, err)

			_, c, err := tc.e.EncryptData(ke, append(unhex(t, tc.confounder), tc.plain...))
			require.NoError(t, err)
			assert.Equal(t, ct[:len(ct)-16], c)

			for i := range ct {
				ct[i] ^= 1
				_, err = tc.e.DecryptMessage(key, ct, tc.usage)
				assert.EqualError(t, err, "integrity verification failed", "octet %d", i)
				ct[i] ^= 1
			}
		})
	}
}

// TestCamelliaChecksum has test vectors of RFC 6803.
func TestCamelliaChecksum(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		e                    etype.EType
		usage                uint32
		plain, key, expected string
	}{
		{Camellia128CtsCmac{}, 7, "abcdefghijk", "1dc46a8d763f4f93742bcba3387576c3", "1178e6c5c47a8c1ae0c4b9c7d4eb7b6b"},
		{Camellia128CtsCmac{}, 8, "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "5027bc231d0f3a9d23333f1ca6fdbe7c", "d1b34f7004a731f23a0c00bf6c3f753a"},
		{Camellia256CtsCmac{}, 9, "123456789", "b61c86cc4e5d2757545ad423399fb7031ecab913cbb900bd7a3c6dd8bf92015b", "87a12cfd2b96214810f01c826e7744b1"},
		{Camellia256CtsCmac{}, 10, "!@#$%^&*()!@#$%^&*()!@#$%^&*()", "32164c5b434d1d1538e4cfd9be8040fe8c4ac7acc4b93d3314d2133668147a05", "3fa0b42355e52b189187294aa252ab64"},
	}

	for _, tc := range testCases {
		key := unhex(t, tc.key)

		sum, err := tc.e.GetChecksumHash(key, []byte(tc.plain), tc.usage)
		require.NoError(t, err)
		assert.Equal(t, tc.expected, hex.EncodeToString(sum))

		assert.True(t, tc.e.VerifyChecksum(key, []byte(tc.plain), sum, tc.usage))
		assert.False(t, tc.e.VerifyChecksum(key, []byte(tc.plain), sum, tc.usage+1))
		assert.False(t, tc.e.VerifyChecksum(key, []byte(tc.plain), nil, tc.usage))
		assert.False(t, tc.e.VerifyChecksum(nil, []byte(tc.plain), nil, tc.usage))
	}
}

func TestCamelliaShouldRefuseInvalidInput(t *testing.T) {
	t.Parallel()

	for _, e := range camelliaETypes() {
		key := make([]byte, e.GetKeyByteSize())

		for n := range 32 {
			_, err := e.DecryptMessage(key, make([]byte, n), 1)
			assert.ErrorContains(t, err, "too short", "%d octets", n)
		}

		_, _, err := e.EncryptMessage(key, []byte("message"), 0)
		assert.ErrorContains(t, err, "key usage 0")

		// The key of the other type is of a size that Camellia has too.
		wrong := make([]byte, 48-e.GetKeyByteSize())

		_, _, err = e.EncryptMessage(wrong, []byte("message"), 1)
		assert.ErrorContains(t, err, "incorrect keysize")

		_, err = e.DecryptMessage(wrong, make([]byte, 40), 1)
		assert.ErrorContains(t, err, "incorrect keysize")

		_, _, err = e.EncryptData(wrong, make([]byte, 40))
		assert.ErrorContains(t, err, "incorrect keysize")

		_, err = e.DecryptData(wrong, make([]byte, 40))
		assert.ErrorContains(t, err, "incorrect keysize")

		assert.False(t, e.VerifyIntegrity(key, make([]byte, 15), nil, 1))
		assert.False(t, e.VerifyIntegrity(wrong, make([]byte, 40), nil, 1))
	}
}

func TestRegisterCamellia(t *testing.T) {
	restoreRegistries(t)

	for _, e := range camelliaETypes() {
		_, err := GetEType(e.GetETypeID())
		assert.Error(t, err)

		_, err = GetChecksumEType(e.GetHashID())
		assert.Error(t, err)
	}

	RegisterCamellia()

	for _, expected := range camelliaETypes() {
		e, err := GetEType(expected.GetETypeID())
		require.NoError(t, err)
		assert.Equal(t, expected, e)

		e, err = GetChecksumEType(expected.GetHashID())
		require.NoError(t, err)
		assert.Equal(t, expected, e)

		key := types.EncryptionKey{KeyType: e.GetETypeID(), KeyValue: make([]byte, e.GetKeyByteSize())}

		prf, err := PseudoRandom(key, []byte("input"))
		require.NoError(t, err)
		assert.Len(t, prf, 16)
	}

	_, err := PseudoRandom(types.EncryptionKey{KeyType: etypeID.CAMELLIA256_CTS_CMAC, KeyValue: make([]byte, 16)}, nil)
	assert.ErrorContains(t, err, "16 octets long")
}

func camelliaETypes() []etype.EType {
	return []etype.EType{&Camellia128CtsCmac{}, &Camellia256CtsCmac{}}
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()

	b, err := hex.DecodeString(s)
	require.NoError(t, err)

	return b
}
