// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package rfc3962_test

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/crypto/common"
	"github.com/go-krb5/krb5/crypto/etype"
	"github.com/go-krb5/krb5/crypto/rfc3962"
)

func TestStringToKey(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name        string
		iterations  uint32
		passphrase  string
		salt        string
		tempKey128  string
		finalKey128 string
		tempKey256  string
		finalKey256 string
	}{
		{
			name:        "RFC3962AppendixBIterationCount1",
			iterations:  1,
			passphrase:  "password",
			salt:        "ATHENA.MIT.EDUraeburn",
			tempKey128:  "cdedb5281bb2f801565a1122b2563515",
			finalKey128: "42263c6e89f4fc28b8df68ee09799f15",
			tempKey256:  "cdedb5281bb2f801565a1122b25635150ad1f7a04bb9f3a333ecc0e2e1f70837",
			finalKey256: "fe697b52bc0d3ce14432ba036a92e65bbb52280990a2fa27883998d72af30161",
		},
		{
			name:        "RFC3962AppendixBIterationCount2",
			iterations:  2,
			passphrase:  "password",
			salt:        "ATHENA.MIT.EDUraeburn",
			tempKey128:  "01dbee7f4a9e243e988b62c73cda935d",
			finalKey128: "c651bf29e2300ac27fa469d693bdda13",
			tempKey256:  "01dbee7f4a9e243e988b62c73cda935da05378b93244ec8f48a99e61ad799d86",
			finalKey256: "a2e16d16b36069c135d5e9d2e25f896102685618b95914b467c67622225824ff",
		},
		{
			name:        "RFC3962AppendixBIterationCount1200",
			iterations:  1200,
			passphrase:  "password",
			salt:        "ATHENA.MIT.EDUraeburn",
			tempKey128:  "5c08eb61fdf71e4e4ec3cf6ba1f5512b",
			finalKey128: "4c01cd46d632d01e6dbe230a01ed642a",
			tempKey256:  "5c08eb61fdf71e4e4ec3cf6ba1f5512ba7e52ddbc5e5142f708a31e2e62b1e13",
			finalKey256: "55a6ac740ad17b4846941051e1e8b0a7548d93b0ab30a8bc3ff16280382b8c2a",
		},
		{
			name:        "RFC3962AppendixBIterationCount5WithBinarySalt",
			iterations:  5,
			passphrase:  "password",
			salt:        "0x1234567878563412",
			tempKey128:  "d1daa78615f287e6a1c8b120d7062a49",
			finalKey128: "e9b23d52273747dd5c35cb55be619d8e",
			tempKey256:  "d1daa78615f287e6a1c8b120d7062a493f98d203e6be49a6adf4fa574b6e64ee",
			finalKey256: "97a4e786be20d81a382d5ebc96d5909cabcdadc87ca48f574504159f16c36e31",
		},
		{
			name:        "RFC3962AppendixB64CharPassphrase",
			iterations:  1200,
			passphrase:  "XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX",
			salt:        "pass phrase equals block size",
			tempKey128:  "139c30c0966bc32ba55fdbf212530ac9",
			finalKey128: "59d1bb789a828b1aa54ef9c2883f69ed",
			tempKey256:  "139c30c0966bc32ba55fdbf212530ac9c5ec59f1a452f5cc9ad940fea0598ed1",
			finalKey256: "89adee3608db8bc71f1bfbfe459486b05618b70cbae22092534e56c553ba4b34",
		},
		{
			name:        "RFC3962AppendixB65CharPassphrase",
			iterations:  1200,
			passphrase:  "XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX",
			salt:        "pass phrase exceeds block size",
			tempKey128:  "9ccad6d468770cd51b10e6a68721be61",
			finalKey128: "cb8005dc5f90179a7f02104c0018751d",
			tempKey256:  "9ccad6d468770cd51b10e6a68721be611a8b4d282601db3b36be9246915ec82a",
			finalKey256: "d78c5c9cb872a8c9dad4697f0bb5b2d21496c82beb2caeda2112fceea057401b",
		},
		{
			name:        "RFC3962AppendixBUTF8PassphraseGClef",
			iterations:  50,
			passphrase:  "𝄞",
			salt:        "EXAMPLE.COMpianist",
			tempKey128:  "6b9cf26d45455a43a5b8bb276a403b39",
			finalKey128: "f149c1f2e154a73452d43e7fe62a56e5",
			tempKey256:  "6b9cf26d45455a43a5b8bb276a403b39e7fe37a0c41e02c281ff3069e1e94f52",
			finalKey256: "4b6d9839f84406df1f09cc166db4b83c571848b784a3d6bdc346589a3e393f9e",
		},
	}

	for _, tc := range testCases {
		t.Run("AES128", func(t *testing.T) {
			t.Run(tc.name, func(t *testing.T) {
				var e crypto.Aes128CtsHmacSha96

				salt := decodeHex(tc.salt)

				k, err := rfc3962.StringToKey(tc.passphrase, salt, common.IterationsToS2Kparams(tc.iterations), e)
				require.NoError(t, err)

				assert.Equal(t, tc.finalKey128, hex.EncodeToString(k))
			})
		})
	}

	for _, tc := range testCases {
		t.Run("AES256", func(t *testing.T) {
			t.Run(tc.name, func(t *testing.T) {
				var e crypto.Aes256CtsHmacSha96

				salt := decodeHex(tc.salt)

				k, err := rfc3962.StringToKey(tc.passphrase, salt, common.IterationsToS2Kparams(tc.iterations), e)
				require.NoError(t, err)

				assert.Equal(t, tc.finalKey256, hex.EncodeToString(k))
			})
		})
	}
}

func TestCBCCTSAES128(t *testing.T) {
	t.Parallel()

	// RFC 3962 Appendix B - CBC with ciphertext stealing test vectors.
	aesKey, _ := hex.DecodeString("636869636b656e207465726979616b69")

	testCases := []struct {
		name   string
		input  string
		output string
		nextIV string
	}{
		{
			name:   "17Bytes1Block1Byte",
			input:  "4920776f756c64206c696b652074686520",
			output: "c6353568f2bf8cb4d8a580362da7ff7f97",
			nextIV: "c6353568f2bf8cb4d8a580362da7ff7f",
		},
		{
			name:   "31Bytes1Block15Bytes",
			input:  "4920776f756c64206c696b65207468652047656e6572616c20476175277320",
			output: "fc00783e0efdb2c1d445d4c8eff7ed2297687268d6ecccc0c07b25e25ecfe5",
			nextIV: "fc00783e0efdb2c1d445d4c8eff7ed22",
		},
		{
			name:   "32Bytes2Blocks",
			input:  "4920776f756c64206c696b65207468652047656e6572616c2047617527732043",
			output: "39312523a78662d5be7fcbcc98ebf5a897687268d6ecccc0c07b25e25ecfe584",
			nextIV: "39312523a78662d5be7fcbcc98ebf5a8",
		},
		{
			name:   "47Bytes2Blocks15Bytes",
			input:  "4920776f756c64206c696b65207468652047656e6572616c20476175277320436869636b656e2c20706c656173652c",
			output: "97687268d6ecccc0c07b25e25ecfe584b3fffd940c16a18c1b5549d2f838029e39312523a78662d5be7fcbcc98ebf5",
			nextIV: "b3fffd940c16a18c1b5549d2f838029e",
		},
		{
			name:   "48Bytes3Blocks",
			input:  "4920776f756c64206c696b65207468652047656e6572616c20476175277320436869636b656e2c20706c656173652c20",
			output: "97687268d6ecccc0c07b25e25ecfe5849dad8bbb96c4cdc03bc103e1a194bbd839312523a78662d5be7fcbcc98ebf5a8",
			nextIV: "9dad8bbb96c4cdc03bc103e1a194bbd8",
		},
		{
			name:   "64Bytes4Blocks",
			input:  "4920776f756c64206c696b65207468652047656e6572616c20476175277320436869636b656e2c20706c656173652c20616e6420776f6e746f6e20736f75702e",
			output: "97687268d6ecccc0c07b25e25ecfe58439312523a78662d5be7fcbcc98ebf5a84807efe836ee89a526730dbc2f7bc8409dad8bbb96c4cdc03bc103e1a194bbd8",
			nextIV: "4807efe836ee89a526730dbc2f7bc840",
		},
	}

	for _, tc := range testCases {
		var e crypto.Aes128CtsHmacSha96

		t.Run(tc.name, func(t *testing.T) {
			input, _ := hex.DecodeString(tc.input)
			expectedOutput, _ := hex.DecodeString(tc.output)

			actualIV, actualOutput, err := rfc3962.EncryptData(aesKey, input, &e)
			require.NoError(t, err)

			assert.Equal(t, tc.output, hex.EncodeToString(actualOutput))
			assert.Equal(t, tc.nextIV, hex.EncodeToString(actualIV))

			decrypted, err := rfc3962.DecryptData(aesKey, expectedOutput, &e)
			require.NoError(t, err)

			assert.Equal(t, tc.input, hex.EncodeToString(decrypted))
		})
	}
}

func TestEncryptDecryptMessage(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name      string
		key128    string
		key256    string
		plaintext string
		usage     uint32
	}{
		{
			name:      "EmptyPlaintext",
			key128:    "0123456789abcdef0123456789abcdef",
			key256:    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			plaintext: "",
			usage:     2,
		},
		{
			name:      "ShortPlaintext",
			key128:    "0123456789abcdef0123456789abcdef",
			key256:    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			plaintext: "48656c6c6f",
			usage:     2,
		},
		{
			name:      "BlockSizedPlaintext",
			key128:    "0123456789abcdef0123456789abcdef",
			key256:    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			plaintext: "0123456789abcdef0123456789abcdef",
			usage:     2,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			plaintext, _ := hex.DecodeString(tc.plaintext)

			t.Run("AES128", func(t *testing.T) {
				var e crypto.Aes128CtsHmacSha96

				key, err := hex.DecodeString(tc.key128)
				require.NoError(t, err)

				_, encryptedMessage, err := rfc3962.EncryptMessage(key, plaintext, tc.usage, &e)
				require.NoError(t, err)

				decryptedMessage, err := rfc3962.DecryptMessage(key, encryptedMessage, tc.usage, &e)
				require.NoError(t, err)

				assert.Equal(t, plaintext, decryptedMessage)
			})

			t.Run("AES256", func(t *testing.T) {
				var e crypto.Aes256CtsHmacSha96

				key, err := hex.DecodeString(tc.key256)
				require.NoError(t, err)

				_, encryptedMessage, err := rfc3962.EncryptMessage(key, plaintext, tc.usage, &e)
				require.NoError(t, err)

				decryptedMessage, err := rfc3962.DecryptMessage(key, encryptedMessage, tc.usage, &e)
				require.NoError(t, err)

				assert.Equal(t, plaintext, decryptedMessage)
			})
		})
	}
}

func TestEncryptDataInvalidKeySize(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name          string
		wrongKeySize  int
		plaintext     string
		expectedError string
	}{
		{
			name:          "AES128WithWrongKeySize",
			wrongKeySize:  24,
			plaintext:     "test data",
			expectedError: "incorrect keysize: expected: 16 actual: 24",
		},
		{
			name:          "AES128WithTooSmallKey",
			wrongKeySize:  8,
			plaintext:     "test data",
			expectedError: "incorrect keysize: expected: 16 actual: 8",
		},
	}

	var e crypto.Aes128CtsHmacSha96

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			wrongKey := make([]byte, tc.wrongKeySize)
			plaintext := []byte(tc.plaintext)

			_, _, err := rfc3962.EncryptData(wrongKey, plaintext, &e)

			assert.Error(t, err)
			assert.Contains(t, err.Error(), tc.expectedError, "Error message not as expected")
		})
	}
}

func TestDecryptMessageShouldRejectInvalidInput(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name           string
		etype          etype.EType
		keySize        int
		ciphertextSize int
		expectedErr    string
	}{
		{name: "AES128IntegrityVerificationFailure", etype: &crypto.Aes128CtsHmacSha96{}, keySize: 16, ciphertextSize: 32, expectedErr: "integrity verification failed"},
		{name: "AES128InvalidKeySize", etype: &crypto.Aes128CtsHmacSha96{}, keySize: 24, ciphertextSize: 32, expectedErr: "incorrect keysize"},
		{name: "AES256EmptyCiphertext", etype: &crypto.Aes256CtsHmacSha96{}, keySize: 32, ciphertextSize: 0, expectedErr: "ciphertext is too short to be an encrypted message"},
		{name: "AES256OneOctetCiphertext", etype: &crypto.Aes256CtsHmacSha96{}, keySize: 32, ciphertextSize: 1, expectedErr: "ciphertext is too short to be an encrypted message"},
		{name: "AES256SixOctetsCiphertext", etype: &crypto.Aes256CtsHmacSha96{}, keySize: 32, ciphertextSize: 6, expectedErr: "ciphertext is too short to be an encrypted message"},
		{name: "AES256TwelveOctetsCiphertext", etype: &crypto.Aes256CtsHmacSha96{}, keySize: 32, ciphertextSize: 12, expectedErr: "ciphertext is too short to be an encrypted message"},
		{name: "AES256TwentySevenOctetsCiphertext", etype: &crypto.Aes256CtsHmacSha96{}, keySize: 32, ciphertextSize: 27, expectedErr: "ciphertext is too short to be an encrypted message"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assert.NotPanics(t, func() {
				_, err := rfc3962.DecryptMessage(make([]byte, tc.keySize), make([]byte, tc.ciphertextSize), 2, tc.etype)
				assert.ErrorContains(t, err, tc.expectedErr)
			})
		})
	}
}

func TestEncryptMessageInvalidKeySizeAES128(t *testing.T) {
	t.Parallel()

	var e crypto.Aes128CtsHmacSha96

	wrongKey := make([]byte, 24)
	plaintext := []byte("test data")
	testUsage := uint32(2)

	_, _, err := e.EncryptMessage(wrongKey, plaintext, testUsage)

	assert.Error(t, err)
	assert.Contains(t, err.Error(), "incorrect keysize", "Error message should mention keysize")
}

func decodeHex(s string) string {
	if strings.HasPrefix(s, "0x") {
		b, _ := hex.DecodeString(s[2:])
		return string(b)
	}

	return s
}
