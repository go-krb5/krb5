// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/crypto/etype"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/types"
)

func TestDecryptMessageShouldReadMITCiphertext(t *testing.T) {
	forEachMITEType(t, func(t *testing.T, e etype.EType, f mitCrypto) {
		for _, m := range f.Messages {
			t.Run(m.name(), func(t *testing.T) {
				plain, err := e.DecryptMessage(f.Key, m.Cipher, m.Usage)
				require.NoError(t, err)

				// The simplified profile of RFC 3961 Section 5.3 pads to the block size and leaves the length to the
				// application, so only the start of what triple DES decrypts to is the message.
				require.GreaterOrEqual(t, len(plain), len(m.Plain))
				assert.Equal(t, []byte(m.Plain), append([]byte{}, plain[:len(m.Plain)]...))
				assert.Less(t, len(plain)-len(m.Plain), max(e.GetMessageBlockByteSize(), 1))
			})
		}
	})
}

func TestEncryptMessageShouldProduceCiphertextOfTheLengthMITDoes(t *testing.T) {
	forEachMITEType(t, func(t *testing.T, e etype.EType, f mitCrypto) {
		for _, m := range f.Messages {
			t.Run(m.name(), func(t *testing.T) {
				_, ct, err := e.EncryptMessage(f.Key, m.Plain, m.Usage)
				require.NoError(t, err)
				assert.Len(t, ct, len(m.Cipher))

				plain, err := e.DecryptMessage(f.Key, ct, m.Usage)
				require.NoError(t, err)
				assert.Equal(t, []byte(m.Plain), append([]byte{}, plain[:len(m.Plain)]...))
			})
		}
	})
}

func TestGetChecksumHashShouldMatchMIT(t *testing.T) {
	forEachMITEType(t, func(t *testing.T, e etype.EType, f mitCrypto) {
		for _, m := range f.Messages {
			t.Run(m.name(), func(t *testing.T) {
				assert.Equal(t, m.ChecksumType, e.GetHashID())

				sum, err := e.GetChecksumHash(f.Key, m.Plain, m.Usage)
				require.NoError(t, err)
				assert.Equal(t, []byte(m.Checksum), sum)
				assert.True(t, e.VerifyChecksum(f.Key, m.Plain, m.Checksum, m.Usage))
				assert.False(t, e.VerifyChecksum(f.Key, m.Plain, m.Checksum, m.Usage+100))
			})
		}
	})
}

func TestPseudoRandomShouldMatchMIT(t *testing.T) {
	forEachMITEType(t, func(t *testing.T, e etype.EType, f mitCrypto) {
		for _, p := range f.PRF {
			t.Run(fmt.Sprintf("%q", string(p.Input)), func(t *testing.T) {
				out, err := pseudoRandom(e, f.Key, p.Input)
				require.NoError(t, err)
				assert.Equal(t, []byte(p.Output), out)
			})
		}
	})
}

func TestPseudoRandomShouldYieldTheCombinedKeysMITDoes(t *testing.T) {
	forEachMITEType(t, func(t *testing.T, e etype.EType, f mitCrypto) {
		assert.Equal(t, []byte(f.CF2), cf2(t, e, f.Key, f.Key2))
	})
}

// TestPseudoRandomShouldMatchRFC6113AppendixA checks the only published vectors for the pseudo-random functions of the
// encryption types that predate RFC 8009, which are given as the output of KRB-FX-CF2 for two keys derived from the
// strings "key1" and "key2" and the peppers "a" and "b": https://www.rfc-editor.org/rfc/rfc6113#appendix-A
func TestPseudoRandomShouldMatchRFC6113AppendixA(t *testing.T) {
	registerDeprecated(t)

	for _, tc := range []struct {
		name     string
		id       int32
		expected string
	}{
		{"aes128", etypeID.AES128_CTS_HMAC_SHA1_96, "97df97e4b798b29eb31ed7280287a92a"},
		{"aes256", etypeID.AES256_CTS_HMAC_SHA1_96, "4d6ca4e629785c1f01baf55e2e548566b9617ae3a96868c337cb93b5e72b1c7b"},
		{"des3", etypeID.DES3_CBC_SHA1_KD, "e58f9eb643862c13ad38e529313462a7f73e62834fe54a01"},
		{"rc4", etypeID.RC4_HMAC, "24d7f6b6bae4e5c00d2082c5ebab3672"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, err := GetEType(tc.id)
			require.NoError(t, err)

			k1, err := e.StringToKey("key1", "key1", e.GetDefaultStringToKeyParams())
			require.NoError(t, err)

			k2, err := e.StringToKey("key2", "key2", e.GetDefaultStringToKeyParams())
			require.NoError(t, err)

			assert.Equal(t, tc.expected, hex.EncodeToString(cf2(t, e, k1, k2)))
		})
	}
}

func pseudoRandom(e etype.EType, key, input []byte) ([]byte, error) {
	return PseudoRandom(types.EncryptionKey{KeyType: e.GetETypeID(), KeyValue: key}, input)
}

// cf2 is KRB-FX-CF2 of RFC 6113 Section 5.1 with the peppers "a" and "b".
func cf2(t *testing.T, e etype.EType, k1, k2 []byte) []byte {
	t.Helper()

	size := e.GetKeySeedBitLength() / 8

	plus := func(key []byte, pepper string) (out []byte) {
		for n := byte(1); len(out) < size; n++ {
			b, err := pseudoRandom(e, key, append([]byte{n}, pepper...))
			require.NoError(t, err)
			require.NotEmpty(t, b)

			out = append(out, b...)
		}

		return out[:size]
	}

	seed := make([]byte, size)
	subtle.XORBytes(seed, plus(k1, "a"), plus(k2, "b"))

	return e.RandomToKey(seed)
}

type hexBytes []byte

func (h *hexBytes) UnmarshalText(b []byte) (err error) {
	*h, err = hex.DecodeString(string(b))

	return err
}

type mitCrypto struct {
	EType    int32              `json:"enctype"`
	Key      hexBytes           `json:"key"`
	Key2     hexBytes           `json:"key2"`
	CF2      hexBytes           `json:"cf2"`
	Messages []mitCryptoMessage `json:"messages"`
	PRF      []struct {
		Input  hexBytes `json:"input"`
		Output hexBytes `json:"output"`
	} `json:"prf"`
}

type mitCryptoMessage struct {
	Usage        uint32   `json:"usage"`
	Plain        hexBytes `json:"plain"`
	Cipher       hexBytes `json:"cipher"`
	ChecksumType int32    `json:"checksum_type"`
	Checksum     hexBytes `json:"checksum"`
}

func (m mitCryptoMessage) name() string {
	return fmt.Sprintf("usage%d/%dbytes", m.Usage, len(m.Plain))
}

func registerDeprecated(t *testing.T) {
	t.Helper()

	restoreRegistries(t)

	RegisterDeprecatedDes3CbcSha1Kd()
	RegisterDeprecatedRC4HMAC()
}

func forEachMITEType(t *testing.T, run func(t *testing.T, e etype.EType, f mitCrypto)) {
	t.Helper()

	registerDeprecated(t)

	b, err := os.ReadFile("../test/testdata/mit/crypto.json")
	require.NoError(t, err)

	var fixture struct {
		ETypes []mitCrypto `json:"enctypes"`
	}

	require.NoError(t, json.Unmarshal(b, &fixture))
	require.Len(t, fixture.ETypes, 6)

	for _, f := range fixture.ETypes {
		e, err := GetEType(f.EType)
		require.NoError(t, err)

		t.Run(fmt.Sprintf("etype%d", f.EType), func(t *testing.T) {
			run(t, e, f)
		})
	}
}
