// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package gssapi

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/types"
)

func TestMain(m *testing.M) {
	crypto.RegisterDeprecatedDes3CbcSha1Kd()
	crypto.RegisterDeprecatedRC4HMAC()
	crypto.RegisterCamellia()

	os.Exit(m.Run())
}

func TestNewSecurityLayerSession(t *testing.T) {
	key := testSecurityLayerKey(t, etypeID.AES256_CTS_HMAC_SHA1_96)

	t.Run("ShouldRejectAnUnknownLayer", func(t *testing.T) {
		_, err := NewSecurityLayerSession(key, SecurityLayer(3), true, 0)
		assert.EqualError(t, err, "invalid security layer: 3")
	})

	t.Run("ShouldRejectANegativeMaximumBufferSize", func(t *testing.T) {
		_, err := NewSecurityLayerSession(key, SecurityLayerIntegrity, true, -1)
		assert.EqualError(t, err, "invalid maximum buffer size: -1")
	})

	t.Run("ShouldRejectAnUnknownEncryptionType", func(t *testing.T) {
		_, err := NewSecurityLayerSession(types.EncryptionKey{KeyType: 9999}, SecurityLayerIntegrity, true, 0)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "could not get the encryption type of the session key")
	})

	t.Run("ShouldRejectAMaximumBufferSizeSmallerThanTheTokenOverhead", func(t *testing.T) {
		_, err := NewSecurityLayerSession(key, SecurityLayerConfidentiality, true, 16)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "maximum buffer size 16 is too small")
	})

	t.Run("ShouldReportTheLayerAndBufferSize", func(t *testing.T) {
		s, err := NewSecurityLayerSession(key, SecurityLayerIntegrity, true, 65536)
		require.NoError(t, err)

		assert.Equal(t, SecurityLayerIntegrity, s.Layer())
		assert.Equal(t, 65536, s.MaxBufferSize())
		assert.Equal(t, 65536-HdrLen-12, s.WrapSizeLimit())
	})

	t.Run("ShouldNotLimitTheWrapSizeWithoutABufferSize", func(t *testing.T) {
		s, err := NewSecurityLayerSession(key, SecurityLayerConfidentiality, true, 0)
		require.NoError(t, err)

		assert.Equal(t, 0, s.WrapSizeLimit())
	})
}

func TestSecurityLayerValues(t *testing.T) {
	// RFC 4752 section 3.1 defines the security layer bit-mask.
	assert.Equal(t, SecurityLayer(1), SecurityLayerNone)
	assert.Equal(t, SecurityLayer(2), SecurityLayerIntegrity)
	assert.Equal(t, SecurityLayer(4), SecurityLayerConfidentiality)

	assert.Equal(t, "none", SecurityLayerNone.String())
	assert.Equal(t, "integrity", SecurityLayerIntegrity.String())
	assert.Equal(t, "confidentiality", SecurityLayerConfidentiality.String())
	assert.Equal(t, "unknown security layer (3)", SecurityLayer(3).String())
}

func TestSecurityLayerSessionNone(t *testing.T) {
	initiator, acceptor := testSecurityLayerPair(t, etypeID.AES256_CTS_HMAC_SHA1_96, SecurityLayerNone, 0)

	message := []byte("no security layer was negotiated")

	wrapped, err := initiator.Wrap(message)
	require.NoError(t, err)
	assert.Equal(t, message, wrapped)

	unwrapped, err := acceptor.Unwrap(wrapped)
	require.NoError(t, err)
	assert.Equal(t, message, unwrapped)

	_, err = initiator.WrapWithSASLFraming(message)
	assert.EqualError(t, err, "SASL framing is not applied when no security layer has been negotiated")

	_, err = acceptor.UnwrapFromSASLFraming(bytes.NewReader(nil))
	assert.EqualError(t, err, "SASL framing is not applied when no security layer has been negotiated")
}

func TestSecurityLayerSessionRoundTrip(t *testing.T) {
	messages := map[string][]byte{
		"Empty":     {},
		"Nil":       nil,
		"Short":     []byte("a"),
		"Text":      []byte("the quick brown fox jumps over the lazy dog"),
		"BlockSize": bytes.Repeat([]byte{0xAB}, 16),
		"Long":      bytes.Repeat([]byte("0123456789"), 1000),
	}

	for _, layer := range []SecurityLayer{SecurityLayerIntegrity, SecurityLayerConfidentiality} {
		t.Run(layer.String(), func(t *testing.T) {
			for _, id := range securityLayerEtypes {
				t.Run(strconv.Itoa(int(id)), func(t *testing.T) {
					for name, message := range messages {
						t.Run(name, func(t *testing.T) {
							initiator, acceptor := testSecurityLayerPair(t, id, layer, 0)

							expected := message
							if expected == nil {
								expected = []byte{}
							}

							token, err := initiator.Wrap(message)
							require.NoError(t, err)

							if layer == SecurityLayerConfidentiality && len(message) >= 8 {
								assert.NotContains(t, string(token), string(message))
							}

							actual, err := acceptor.Unwrap(token)
							require.NoError(t, err)
							assert.Equal(t, expected, actual, "the unwrapped message must match the original")

							reply, err := acceptor.Wrap(message)
							require.NoError(t, err)

							actual, err = initiator.Unwrap(reply)
							require.NoError(t, err)
							assert.Equal(t, expected, actual)
						})
					}
				})
			}
		})
	}
}

func TestSecurityLayerSessionTokenFormat(t *testing.T) {
	message := []byte("a message to be wrapped")

	t.Run("Integrity", func(t *testing.T) {
		initiator, _ := testSecurityLayerPair(t, etypeID.AES256_CTS_HMAC_SHA1_96, SecurityLayerIntegrity, 0)

		token, err := initiator.Wrap(message)
		require.NoError(t, err)

		assert.Equal(t, []byte{0x05, 0x04}, token[0:2], "RFC 4121 section 4.2.6.2 token identifier")
		assert.Equal(t, byte(0x00), token[2], "an initiator sets neither the acceptor nor the sealed flag")
		assert.Equal(t, FillerByte, token[3])
		// RFC 4121 section 4.2.3: without confidentiality the EC field holds the length of the trailing checksum.
		assert.Equal(t, uint16(12), binary.BigEndian.Uint16(token[4:6]))
		assert.Equal(t, uint16(0), binary.BigEndian.Uint16(token[6:8]), "RRC")
		assert.Equal(t, uint64(0), binary.BigEndian.Uint64(token[8:16]), "the first sequence number")

		require.Len(t, token, HdrLen+len(message)+12)
		assert.Equal(t, message, token[HdrLen:HdrLen+len(message)])
	})

	t.Run("Confidentiality", func(t *testing.T) {
		initiator, _ := testSecurityLayerPair(t, etypeID.AES256_CTS_HMAC_SHA1_96, SecurityLayerConfidentiality, 0)

		token, err := initiator.Wrap(message)
		require.NoError(t, err)

		assert.Equal(t, []byte{0x05, 0x04}, token[0:2])
		assert.Equal(t, FlagSealed, token[2], "an initiator sealing a token sets only the sealed flag")
		assert.Equal(t, FillerByte, token[3])
		// RFC 4121 section 4.2.3: with confidentiality the EC field holds the length of the filler, which a
		// ciphertext stealing encryption type never needs.
		assert.Equal(t, uint16(0), binary.BigEndian.Uint16(token[4:6]))
		assert.Equal(t, uint16(0), binary.BigEndian.Uint16(token[6:8]), "RRC")

		assert.Len(t, token, HdrLen+16+len(message)+HdrLen+12)
	})

	t.Run("Acceptor", func(t *testing.T) {
		_, acceptor := testSecurityLayerPair(t, etypeID.AES256_CTS_HMAC_SHA1_96, SecurityLayerIntegrity, 0)

		token, err := acceptor.Wrap(message)
		require.NoError(t, err)

		assert.Equal(t, FlagSentByAcceptor, token[2])
	})
}

// RFC 1964 Section 1.2.2.3.
func TestSecurityLayerSessionPaddingIsRemoved(t *testing.T) {
	for messageLen := range 32 {
		initiator, acceptor := testSecurityLayerPair(t, etypeID.DES3_CBC_SHA1_KD, SecurityLayerConfidentiality, 0)

		message := bytes.Repeat([]byte{0xCD}, messageLen)

		token, err := initiator.Wrap(message)
		require.NoError(t, err)

		actual, err := acceptor.Unwrap(token)
		require.NoError(t, err)
		assert.Equal(t, message, actual, "message of %d bytes", messageLen)
	}
}

func TestSecurityLayerSessionSequenceNumbers(t *testing.T) {
	t.Run("ShouldIncrementPerToken", func(t *testing.T) {
		initiator, acceptor := testSecurityLayerPair(t, etypeID.AES256_CTS_HMAC_SHA1_96, SecurityLayerIntegrity, 0)

		for i := range uint64(4) {
			token, err := initiator.Wrap([]byte("message"))
			require.NoError(t, err)

			assert.Equal(t, i, binary.BigEndian.Uint64(token[8:16]))

			_, err = acceptor.Unwrap(token)
			require.NoError(t, err)
		}
	})

	t.Run("ShouldRejectAReplayedToken", func(t *testing.T) {
		initiator, acceptor := testSecurityLayerPair(t, etypeID.AES256_CTS_HMAC_SHA1_96, SecurityLayerConfidentiality, 0)

		token, err := initiator.Wrap([]byte("message"))
		require.NoError(t, err)

		_, err = acceptor.Unwrap(token)
		require.NoError(t, err)

		_, err = acceptor.Unwrap(token)
		assert.EqualError(t, err, "wrap token sequence number 0 is out of sequence, expected 1")
	})

	t.Run("ShouldRejectAReorderedToken", func(t *testing.T) {
		initiator, acceptor := testSecurityLayerPair(t, etypeID.AES256_CTS_HMAC_SHA1_96, SecurityLayerIntegrity, 0)

		first, err := initiator.Wrap([]byte("first"))
		require.NoError(t, err)

		second, err := initiator.Wrap([]byte("second"))
		require.NoError(t, err)

		third, err := initiator.Wrap([]byte("third"))
		require.NoError(t, err)

		_, err = acceptor.Unwrap(first)
		require.NoError(t, err)

		_, err = acceptor.Unwrap(third)
		assert.EqualError(t, err, "wrap token sequence number 2 is out of sequence, expected 1")

		_, err = acceptor.Unwrap(second)
		require.NoError(t, err)
	})

	t.Run("ShouldAdoptTheFirstSequenceNumberReceived", func(t *testing.T) {
		key := testSecurityLayerKey(t, etypeID.AES256_CTS_HMAC_SHA1_96)

		initiator, err := NewSecurityLayerSession(key, SecurityLayerIntegrity, true, 0, InitialSendSequenceNumber(1234))
		require.NoError(t, err)

		acceptor, err := NewSecurityLayerSession(key, SecurityLayerIntegrity, false, 0)
		require.NoError(t, err)

		token, err := initiator.Wrap([]byte("message"))
		require.NoError(t, err)
		assert.Equal(t, uint64(1234), binary.BigEndian.Uint64(token[8:16]))

		_, err = acceptor.Unwrap(token)
		require.NoError(t, err)

		token, err = initiator.Wrap([]byte("message"))
		require.NoError(t, err)

		_, err = acceptor.Unwrap(token)
		require.NoError(t, err)
	})

	t.Run("ShouldRequireTheConfiguredSequenceNumber", func(t *testing.T) {
		key := testSecurityLayerKey(t, etypeID.AES256_CTS_HMAC_SHA1_96)

		initiator, err := NewSecurityLayerSession(key, SecurityLayerIntegrity, true, 0)
		require.NoError(t, err)

		acceptor, err := NewSecurityLayerSession(key, SecurityLayerIntegrity, false, 0, InitialReceiveSequenceNumber(7))
		require.NoError(t, err)

		token, err := initiator.Wrap([]byte("message"))
		require.NoError(t, err)

		_, err = acceptor.Unwrap(token)
		assert.EqualError(t, err, "wrap token sequence number 0 is out of sequence, expected 7")
	})
}

// RFC 4121 Section 4.2.1.
func TestSecurityLayerSessionSequenceNumberAfter32Bits(t *testing.T) {
	testCases := []struct {
		name     string
		have     []SecurityLayerOption
		expected uint64
	}{
		{name: "Default", expected: 1 << 32},
		{name: "SequenceNumbersOf32Bits", have: []SecurityLayerOption{SequenceNumbersOf32Bits()}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			key := testSecurityLayerKey(t, etypeID.AES256_CTS_HMAC_SHA1_96)

			initiator, err := NewSecurityLayerSession(key, SecurityLayerConfidentiality, true, 0, append(tc.have, InitialSendSequenceNumber(math.MaxUint32))...)
			require.NoError(t, err)

			acceptor, err := NewSecurityLayerSession(key, SecurityLayerConfidentiality, false, 0, append(tc.have, InitialReceiveSequenceNumber(math.MaxUint32))...)
			require.NoError(t, err)

			for _, expected := range []uint64{math.MaxUint32, tc.expected, tc.expected + 1} {
				token, err := initiator.Wrap([]byte("message"))
				require.NoError(t, err)
				assert.Equal(t, expected, binary.BigEndian.Uint64(token[8:16]))

				_, err = acceptor.Unwrap(token)
				require.NoError(t, err)
			}
		})
	}
}

func TestSecurityLayerSessionUnwrapRejections(t *testing.T) {
	message := []byte("a message to be wrapped")

	t.Run("ShouldRejectAShortToken", func(t *testing.T) {
		_, acceptor := testSecurityLayerPair(t, etypeID.AES256_CTS_HMAC_SHA1_96, SecurityLayerIntegrity, 0)

		_, err := acceptor.Unwrap([]byte{0x05, 0x04})
		assert.EqualError(t, err, "wrap token of 2 bytes is shorter than the 16 byte header")
	})

	t.Run("ShouldRejectAWrongTokenID", func(t *testing.T) {
		initiator, acceptor := testSecurityLayerPair(t, etypeID.AES256_CTS_HMAC_SHA1_96, SecurityLayerIntegrity, 0)

		token, err := initiator.Wrap(message)
		require.NoError(t, err)

		token[1] = 0x01

		_, err = acceptor.Unwrap(token)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "wrong Token ID")
	})

	t.Run("ShouldRejectAWrongFillerByte", func(t *testing.T) {
		initiator, acceptor := testSecurityLayerPair(t, etypeID.AES256_CTS_HMAC_SHA1_96, SecurityLayerIntegrity, 0)

		token, err := initiator.Wrap(message)
		require.NoError(t, err)

		token[3] = 0x00

		_, err = acceptor.Unwrap(token)
		assert.EqualError(t, err, "unexpected filler byte: expecting 0xFF, was 00")
	})

	t.Run("ShouldRejectATokenReflectedBackToItsSender", func(t *testing.T) {
		initiator, _ := testSecurityLayerPair(t, etypeID.AES256_CTS_HMAC_SHA1_96, SecurityLayerConfidentiality, 0)

		token, err := initiator.Wrap(message)
		require.NoError(t, err)

		_, err = initiator.Unwrap(token)
		assert.EqualError(t, err, "expected acceptor flag is not set: expecting a token from the acceptor, not the initiator")
	})

	t.Run("ShouldRejectAnAcceptorTokenSentToAnAcceptor", func(t *testing.T) {
		_, acceptor := testSecurityLayerPair(t, etypeID.AES256_CTS_HMAC_SHA1_96, SecurityLayerIntegrity, 0)

		token, err := acceptor.Wrap(message)
		require.NoError(t, err)

		_, err = acceptor.Unwrap(token)
		assert.EqualError(t, err, "unexpected acceptor flag is set: not expecting a token from the acceptor")
	})

	t.Run("ShouldRejectAnUnsealedTokenWhenConfidentialityWasNegotiated", func(t *testing.T) {
		key := testSecurityLayerKey(t, etypeID.AES256_CTS_HMAC_SHA1_96)

		initiator, err := NewSecurityLayerSession(key, SecurityLayerIntegrity, true, 0)
		require.NoError(t, err)

		acceptor, err := NewSecurityLayerSession(key, SecurityLayerConfidentiality, false, 0)
		require.NoError(t, err)

		token, err := initiator.Wrap(message)
		require.NoError(t, err)

		_, err = acceptor.Unwrap(token)
		assert.EqualError(t, err, "wrap token does not match the negotiated confidentiality security layer: sealed flag is false")
	})

	t.Run("ShouldAcceptASealedTokenWhenIntegrityWasNegotiated", func(t *testing.T) {
		key := testSecurityLayerKey(t, etypeID.AES256_CTS_HMAC_SHA1_96)

		initiator, err := NewSecurityLayerSession(key, SecurityLayerConfidentiality, true, 0)
		require.NoError(t, err)

		acceptor, err := NewSecurityLayerSession(key, SecurityLayerIntegrity, false, 0)
		require.NoError(t, err)

		token, err := initiator.Wrap(message)
		require.NoError(t, err)

		actual, err := acceptor.Unwrap(token)
		require.NoError(t, err)
		assert.Equal(t, message, actual)

		signer, err := NewSecurityLayerSession(key, SecurityLayerIntegrity, true, 0, InitialSendSequenceNumber(1))
		require.NoError(t, err)

		next, err := signer.Wrap(message)
		require.NoError(t, err)

		actual, err = acceptor.Unwrap(next)
		require.NoError(t, err)
		assert.Equal(t, message, actual)
	})

	t.Run("ShouldRejectATamperedSealedTokenWhenIntegrityWasNegotiated", func(t *testing.T) {
		key := testSecurityLayerKey(t, etypeID.AES256_CTS_HMAC_SHA1_96)

		initiator, err := NewSecurityLayerSession(key, SecurityLayerConfidentiality, true, 0)
		require.NoError(t, err)

		acceptor, err := NewSecurityLayerSession(key, SecurityLayerIntegrity, false, 0)
		require.NoError(t, err)

		token, err := initiator.Wrap(message)
		require.NoError(t, err)

		token[len(token)-1] ^= 0xFF

		_, err = acceptor.Unwrap(token)
		assert.Error(t, err)
	})

	t.Run("ShouldRejectATamperedIntegrityPayload", func(t *testing.T) {
		initiator, acceptor := testSecurityLayerPair(t, etypeID.AES256_CTS_HMAC_SHA1_96, SecurityLayerIntegrity, 0)

		token, err := initiator.Wrap(message)
		require.NoError(t, err)

		token[HdrLen] ^= 0xFF

		_, err = acceptor.Unwrap(token)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "checksum mismatch")
	})

	t.Run("ShouldRejectATamperedChecksum", func(t *testing.T) {
		initiator, acceptor := testSecurityLayerPair(t, etypeID.AES256_CTS_HMAC_SHA1_96, SecurityLayerIntegrity, 0)

		token, err := initiator.Wrap(message)
		require.NoError(t, err)

		token[len(token)-1] ^= 0xFF

		_, err = acceptor.Unwrap(token)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "checksum mismatch")
	})

	t.Run("ShouldRejectAnInconsistentChecksumLength", func(t *testing.T) {
		initiator, acceptor := testSecurityLayerPair(t, etypeID.AES256_CTS_HMAC_SHA1_96, SecurityLayerIntegrity, 0)

		token, err := initiator.Wrap(message)
		require.NoError(t, err)

		binary.BigEndian.PutUint16(token[4:6], uint16(len(token)))

		_, err = acceptor.Unwrap(token)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "inconsistent checksum length")
	})

	t.Run("ShouldRejectATamperedCiphertext", func(t *testing.T) {
		initiator, acceptor := testSecurityLayerPair(t, etypeID.AES256_CTS_HMAC_SHA1_96, SecurityLayerConfidentiality, 0)

		token, err := initiator.Wrap(message)
		require.NoError(t, err)

		token[HdrLen] ^= 0xFF

		_, err = acceptor.Unwrap(token)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "could not decrypt the wrap token payload")
	})

	t.Run("ShouldRejectAShortCiphertext", func(t *testing.T) {
		initiator, acceptor := testSecurityLayerPair(t, etypeID.AES256_CTS_HMAC_SHA1_96, SecurityLayerConfidentiality, 0)

		token, err := initiator.Wrap(message)
		require.NoError(t, err)

		_, err = acceptor.Unwrap(token[:HdrLen+8])
		assert.EqualError(t, err, "wrap token payload of 8 bytes is too short to be decrypted, expected more than 28")
	})

	t.Run("ShouldRejectATamperedSealedHeader", func(t *testing.T) {
		initiator, acceptor := testSecurityLayerPair(t, etypeID.AES256_CTS_HMAC_SHA1_96, SecurityLayerConfidentiality, 0)

		token, err := initiator.Wrap(message)
		require.NoError(t, err)

		token[15] ^= 0x01

		_, err = acceptor.Unwrap(token)
		assert.EqualError(t, err, "wrap token header does not match the copy of it encrypted with the payload")
	})

	t.Run("ShouldRejectATokenLargerThanTheMaximumBufferSize", func(t *testing.T) {
		key := testSecurityLayerKey(t, etypeID.AES256_CTS_HMAC_SHA1_96)

		initiator, err := NewSecurityLayerSession(key, SecurityLayerIntegrity, true, 0)
		require.NoError(t, err)

		acceptor, err := NewSecurityLayerSession(key, SecurityLayerIntegrity, false, 64)
		require.NoError(t, err)

		token, err := initiator.Wrap(bytes.Repeat([]byte{0x01}, 128))
		require.NoError(t, err)

		_, err = acceptor.Unwrap(token)
		assert.EqualError(t, err, "wrap token of 156 bytes exceeds the maximum buffer size of 64 bytes")
	})
}

func TestSecurityLayerSessionWrapMaxBufferSize(t *testing.T) {
	initiator, _ := testSecurityLayerPair(t, etypeID.AES256_CTS_HMAC_SHA1_96, SecurityLayerIntegrity, 64)

	token, err := initiator.Wrap(bytes.Repeat([]byte{0x01}, initiator.WrapSizeLimit()))
	require.NoError(t, err)
	assert.Len(t, token, 64)

	_, err = initiator.Wrap(bytes.Repeat([]byte{0x01}, initiator.WrapSizeLimit()+1))
	assert.EqualError(t, err, "wrap token of 65 bytes exceeds the maximum buffer size of 64 bytes")
}

// TestSecurityLayerSessionRotatedToken asserts that a token rotated by the RRC field can be read, which RFC 4121
// section 4.2.5 requires of a receiver for any rotation count, including one longer than the token data.
func TestSecurityLayerSessionRotatedToken(t *testing.T) {
	for _, layer := range []SecurityLayer{SecurityLayerIntegrity, SecurityLayerConfidentiality} {
		t.Run(layer.String(), func(t *testing.T) {
			message := []byte("a message that will be rotated")

			for _, rrc := range []uint16{0, 1, 12, 28, 41, 4096, 65535} {
				initiator, acceptor := testSecurityLayerPair(t, etypeID.AES256_CTS_HMAC_SHA1_96, layer, 0)

				token, err := initiator.Wrap(message)
				require.NoError(t, err)

				rotated := rotateSecurityLayerToken(t, token, rrc)

				actual, err := acceptor.Unwrap(rotated)
				require.NoError(t, err, "rotation count %d", rrc)
				assert.Equal(t, message, actual, "rotation count %d", rrc)
			}
		})
	}
}

func TestSecurityLayerSessionUnrotate(t *testing.T) {
	// The example of RFC 4121 section 4.2.5.
	data := []byte("aabbccddeeffgghh")
	rotated := []byte("ffgghhaabbccddee")

	assert.Equal(t, data, unrotate(rotated, 6))
	assert.Equal(t, data, unrotate(data, 0))
	assert.Equal(t, data, unrotate(rotated, 6+len(data)*2), "a rotation count longer than the data")
	assert.Empty(t, unrotate([]byte{}, 9))
}

// RFC 4752 Section 3.1.
func TestSecurityLayerSessionMaxReceiveBufferSize(t *testing.T) {
	testCases := []struct {
		name string
		have []SecurityLayerOption
		size int
		err  string
	}{
		{name: "Default", size: 128, err: "exceeds the maximum buffer size of 64 bytes"},
		{name: "Larger", have: []SecurityLayerOption{MaxReceiveBufferSize(256)}, size: 128},
		{name: "TooLarge", have: []SecurityLayerOption{MaxReceiveBufferSize(256)}, size: 512, err: "exceeds the maximum buffer size of 256 bytes"},
		{name: "Unlimited", have: []SecurityLayerOption{MaxReceiveBufferSize(0)}, size: 512},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			key := testSecurityLayerKey(t, etypeID.AES256_CTS_HMAC_SHA1_96)
			message := bytes.Repeat([]byte{0x01}, tc.size)

			initiator, err := NewSecurityLayerSession(key, SecurityLayerIntegrity, true, 0)
			require.NoError(t, err)

			acceptor, err := NewSecurityLayerSession(key, SecurityLayerIntegrity, false, 64, tc.have...)
			require.NoError(t, err)
			assert.Equal(t, 64, acceptor.MaxBufferSize())
			assert.Equal(t, 64-acceptor.tokenOverhead(), acceptor.WrapSizeLimit())

			token, err := initiator.Wrap(message)
			require.NoError(t, err)

			_, unframed := acceptor.Unwrap(token)
			frame := append(binary.BigEndian.AppendUint32(nil, uint32(len(token))), token...)
			_, framed := acceptor.UnwrapFromSASLFraming(bytes.NewReader(frame))

			if tc.err != "" {
				assert.ErrorContains(t, unframed, tc.err)
				assert.ErrorContains(t, framed, tc.err)

				return
			}

			assert.NoError(t, unframed)
			assert.ErrorContains(t, framed, "sequence number")
		})
	}

	t.Run("Negative", func(t *testing.T) {
		_, err := NewSecurityLayerSession(testSecurityLayerKey(t, etypeID.AES256_CTS_HMAC_SHA1_96), SecurityLayerIntegrity, false, 64, MaxReceiveBufferSize(-1))
		assert.EqualError(t, err, "invalid maximum receive buffer size: -1")
	})
}

func TestSecurityLayerSessionSASLFraming(t *testing.T) {
	initiator, acceptor := testSecurityLayerPair(t, etypeID.AES256_CTS_HMAC_SHA1_96, SecurityLayerConfidentiality, 0)

	message := []byte("a message carried in a SASL buffer")

	frame, err := initiator.WrapWithSASLFraming(message)
	require.NoError(t, err)

	// RFC 4422 section 3.7: a four octet length in network byte order that excludes itself.
	require.Greater(t, len(frame), SASLFrameHeaderLen)
	assert.Equal(t, uint32(len(frame)-SASLFrameHeaderLen), binary.BigEndian.Uint32(frame[:SASLFrameHeaderLen]))

	r := bytes.NewReader(frame)

	actual, err := acceptor.UnwrapFromSASLFraming(r)
	require.NoError(t, err)
	assert.Equal(t, message, actual)
	assert.Zero(t, r.Len(), "the reader must be left at the end of the buffer")
}

func TestSecurityLayerSessionUnwrapFromSASLFramingRejections(t *testing.T) {
	t.Run("ShouldRejectATruncatedLength", func(t *testing.T) {
		_, acceptor := testSecurityLayerPair(t, etypeID.AES256_CTS_HMAC_SHA1_96, SecurityLayerIntegrity, 0)

		_, err := acceptor.UnwrapFromSASLFraming(bytes.NewReader([]byte{0x00, 0x00}))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "could not read the SASL buffer length")
		assert.ErrorIs(t, err, io.ErrUnexpectedEOF)
	})

	t.Run("ShouldRejectATruncatedBuffer", func(t *testing.T) {
		_, acceptor := testSecurityLayerPair(t, etypeID.AES256_CTS_HMAC_SHA1_96, SecurityLayerIntegrity, 0)

		_, err := acceptor.UnwrapFromSASLFraming(bytes.NewReader([]byte{0x00, 0x00, 0x00, 0x20, 0x05, 0x04}))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "could not read the SASL buffer")
		assert.ErrorIs(t, err, io.ErrUnexpectedEOF)
	})

	t.Run("ShouldRejectABufferOverTheSessionMaximum", func(t *testing.T) {
		_, acceptor := testSecurityLayerPair(t, etypeID.AES256_CTS_HMAC_SHA1_96, SecurityLayerIntegrity, 1024)

		_, err := acceptor.UnwrapFromSASLFraming(bytes.NewReader([]byte{0x00, 0x00, 0x10, 0x00}))
		assert.EqualError(t, err, "SASL buffer of 4096 bytes exceeds the maximum buffer size of 1024 bytes")
	})

	t.Run("ShouldRejectABufferOverTheDefaultMaximum", func(t *testing.T) {
		_, acceptor := testSecurityLayerPair(t, etypeID.AES256_CTS_HMAC_SHA1_96, SecurityLayerIntegrity, 0)

		_, err := acceptor.UnwrapFromSASLFraming(bytes.NewReader([]byte{0xFF, 0xFF, 0xFF, 0xFF}))
		assert.EqualError(t, err, "SASL buffer of 4294967295 bytes exceeds the maximum buffer size of 16777216 bytes")
	})
}

// TestSecurityLayerSessionKeyUsage asserts the key usage values of RFC 4121 section 2 are used for each direction.
func TestSecurityLayerSessionKeyUsage(t *testing.T) {
	initiator, acceptor := testSecurityLayerPair(t, etypeID.AES256_CTS_HMAC_SHA1_96, SecurityLayerIntegrity, 0)

	assert.Equal(t, uint32(keyusage.GSSAPI_INITIATOR_SEAL), initiator.keyUsage(true))
	assert.Equal(t, uint32(keyusage.GSSAPI_ACCEPTOR_SEAL), initiator.keyUsage(false))
	assert.Equal(t, uint32(keyusage.GSSAPI_ACCEPTOR_SEAL), acceptor.keyUsage(true))
	assert.Equal(t, uint32(keyusage.GSSAPI_INITIATOR_SEAL), acceptor.keyUsage(false))
}

func TestSecureConn(t *testing.T) {
	for _, layer := range []SecurityLayer{SecurityLayerNone, SecurityLayerIntegrity, SecurityLayerConfidentiality} {
		t.Run(layer.String(), func(t *testing.T) {
			client, server := securityLayerPipe(t, layer, 0)

			assert.Equal(t, client.LocalAddr(), client.LocalAddr())
			assert.NotNil(t, client.RemoteAddr())
			require.NoError(t, client.SetDeadline(zeroDeadline()))
			require.NoError(t, client.SetReadDeadline(zeroDeadline()))
			require.NoError(t, client.SetWriteDeadline(zeroDeadline()))

			message := []byte("a request traveling over a protected connection")

			errs := make(chan error, 1)

			go func() {
				_, err := client.Write(message)
				errs <- err
			}()

			actual := make([]byte, len(message))
			_, err := io.ReadFull(server, actual)
			require.NoError(t, err)
			require.NoError(t, <-errs)
			assert.Equal(t, message, actual)

			go func() {
				_, err := server.Write(message)
				errs <- err
			}()

			actual = make([]byte, len(message))
			_, err = io.ReadFull(client, actual)
			require.NoError(t, err)
			require.NoError(t, <-errs)
			assert.Equal(t, message, actual)
		})
	}
}

func TestSecureConnPartialRead(t *testing.T) {
	client, server := securityLayerPipe(t, SecurityLayerConfidentiality, 0)

	message := []byte("0123456789")

	go func() {
		_, _ = client.Write(message)
	}()

	actual := make([]byte, 4)

	n, err := server.Read(actual)
	require.NoError(t, err)
	assert.Equal(t, 4, n)
	assert.Equal(t, []byte("0123"), actual)

	rest := make([]byte, 6)
	_, err = io.ReadFull(server, rest)
	require.NoError(t, err)
	assert.Equal(t, []byte("456789"), rest)
}

func TestSecureConnSplitsLargeWrites(t *testing.T) {
	const maxBufferSize = 512

	client, server := securityLayerPipe(t, SecurityLayerConfidentiality, maxBufferSize)

	message := bytes.Repeat([]byte("0123456789"), 500)

	go func() {
		n, err := client.Write(message)
		assert.NoError(t, err)
		assert.Equal(t, len(message), n)
	}()

	actual := make([]byte, len(message))
	_, err := io.ReadFull(server, actual)
	require.NoError(t, err)
	assert.Equal(t, message, actual)
}

func TestSecureConnEmptyWrite(t *testing.T) {
	client, _ := securityLayerPipe(t, SecurityLayerIntegrity, 0)

	n, err := client.Write(nil)
	require.NoError(t, err)
	assert.Zero(t, n, "an empty write must not put an empty buffer on the wire")
}

func TestSecureConnReadError(t *testing.T) {
	initiator, _ := testSecurityLayerPair(t, etypeID.AES256_CTS_HMAC_SHA1_96, SecurityLayerIntegrity, 0)

	conn := NewSecureConn(&errConn{err: errors.New("connection reset")}, initiator)

	_, err := conn.Read(make([]byte, 16))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "connection reset")

	_, err = conn.Write([]byte("message"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "connection reset")

	require.NoError(t, conn.Close())
}

func TestSecureConnRejectsTamperedTraffic(t *testing.T) {
	initiator, acceptor := testSecurityLayerPair(t, etypeID.AES256_CTS_HMAC_SHA1_96, SecurityLayerIntegrity, 0)

	frame, err := initiator.WrapWithSASLFraming([]byte("a message that will be altered"))
	require.NoError(t, err)

	frame[SASLFrameHeaderLen+HdrLen] ^= 0xFF

	conn := NewSecureConn(&readerConn{r: bytes.NewReader(frame)}, acceptor)

	_, err = conn.Read(make([]byte, 64))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "checksum mismatch")
}

// RFC 4422 Section 3.7.
func TestSecureConnClosesAfterABufferItCannotDecode(t *testing.T) {
	testCases := []struct {
		name     string
		have     func(frame []byte)
		expected string
	}{
		{name: "Tampered", have: func(frame []byte) { frame[len(frame)-1] ^= 0xFF }, expected: "could not decrypt"},
		{name: "TooLong", have: func(frame []byte) { frame[0] = 0xFF }, expected: "exceeds the maximum buffer size"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			initiator, acceptor := testSecurityLayerPair(t, etypeID.AES256_CTS_HMAC_SHA1_96, SecurityLayerConfidentiality, 0)

			frame, err := initiator.WrapWithSASLFraming([]byte("first"))
			require.NoError(t, err)

			have := bytes.Clone(frame)
			tc.have(have)

			peer := &recordingConn{r: bytes.NewReader(append(have, frame...))}
			conn := NewSecureConn(peer, acceptor)

			_, first := conn.Read(make([]byte, 64))
			require.ErrorContains(t, first, tc.expected)
			assert.Equal(t, 1, peer.closed)

			n, err := conn.Read(make([]byte, 64))
			assert.Equal(t, first, err)
			assert.Zero(t, n)

			_, err = conn.Write([]byte("reply"))
			assert.Equal(t, first, err)
			assert.Zero(t, peer.written)
		})
	}
}

// RFC 4422 Section 3.7.
func TestSecureConnClosesWhenItCannotProtectData(t *testing.T) {
	initiator, _ := testSecurityLayerPair(t, etypeID.RC4_HMAC, SecurityLayerConfidentiality, 0)
	initiator.sent = 1 << 32

	peer := &recordingConn{r: bytes.NewReader(nil)}
	conn := NewSecureConn(peer, initiator)

	_, err := conn.Write([]byte("message"))
	require.ErrorIs(t, err, ErrSequenceNumbersExhausted)
	assert.Equal(t, 1, peer.closed)
	assert.Zero(t, peer.written)

	_, err = conn.Read(make([]byte, 64))
	assert.ErrorIs(t, err, ErrSequenceNumbersExhausted)
}

func TestSecureConnReportsAnIncompleteBuffer(t *testing.T) {
	initiator, _ := testSecurityLayerPair(t, etypeID.AES256_CTS_HMAC_SHA1_96, SecurityLayerConfidentiality, 0)

	frame, err := initiator.WrapWithSASLFraming([]byte("message"))
	require.NoError(t, err)

	testCases := []struct {
		name     string
		have     int
		expected error
		closed   int
	}{
		{name: "BetweenBuffers", have: 0, expected: io.EOF},
		{name: "InTheLength", have: 2, expected: io.ErrUnexpectedEOF, closed: 1},
		{name: "AfterTheLength", have: SASLFrameHeaderLen, expected: io.ErrUnexpectedEOF, closed: 1},
		{name: "InTheToken", have: 20, expected: io.ErrUnexpectedEOF, closed: 1},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, acceptor := testSecurityLayerPair(t, etypeID.AES256_CTS_HMAC_SHA1_96, SecurityLayerConfidentiality, 0)
			peer := &recordingConn{r: bytes.NewReader(frame[:tc.have])}

			_, err := NewSecureConn(peer, acceptor).Read(make([]byte, 64))
			require.ErrorIs(t, err, tc.expected)
			assert.Equal(t, tc.closed, peer.closed)
		})
	}
}

func TestSecureConnClosesAfterAnIncompleteWrite(t *testing.T) {
	initiator, _ := testSecurityLayerPair(t, etypeID.AES256_CTS_HMAC_SHA1_96, SecurityLayerConfidentiality, 0)

	peer := &recordingConn{r: bytes.NewReader(nil), writeErr: os.ErrDeadlineExceeded}
	conn := NewSecureConn(peer, initiator)

	_, err := conn.Write([]byte("message"))
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	assert.Equal(t, 1, peer.closed)

	peer.writeErr = nil

	_, err = conn.Write([]byte("message"))
	assert.ErrorIs(t, err, os.ErrDeadlineExceeded)
	assert.Zero(t, peer.written)
}

func TestSecureConnReturnsItsErrorBeforeTheRestOfAMessage(t *testing.T) {
	initiator, acceptor := testSecurityLayerPair(t, etypeID.AES256_CTS_HMAC_SHA1_96, SecurityLayerConfidentiality, 0)

	frame, err := initiator.WrapWithSASLFraming([]byte("message"))
	require.NoError(t, err)

	conn := NewSecureConn(&recordingConn{r: bytes.NewReader(frame), writeErr: io.ErrClosedPipe}, acceptor)

	_, err = conn.Read(make([]byte, 3))
	require.NoError(t, err)

	_, err = conn.Write([]byte("reply"))
	require.ErrorIs(t, err, io.ErrClosedPipe)

	n, err := conn.Read(make([]byte, 64))
	require.ErrorIs(t, err, io.ErrClosedPipe)
	assert.Zero(t, n)

	_, err = conn.Write(nil)
	assert.ErrorIs(t, err, io.ErrClosedPipe)
}

func TestSecureConnReturnsAnErrorThatCameWithData(t *testing.T) {
	testCases := []struct {
		name string
		have int
	}{
		{name: "InTheLength", have: 2},
		{name: "WithTheLength", have: SASLFrameHeaderLen},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			initiator, acceptor := testSecurityLayerPair(t, etypeID.AES256_CTS_HMAC_SHA1_96, SecurityLayerConfidentiality, 0)

			frame, err := initiator.WrapWithSASLFraming([]byte("message"))
			require.NoError(t, err)

			peer := &recordingConn{r: &onceErrReader{r: bytes.NewReader(frame), n: tc.have, err: os.ErrDeadlineExceeded}}
			conn := NewSecureConn(peer, acceptor)
			actual := make([]byte, 64)

			_, err = conn.Read(actual)
			require.ErrorIs(t, err, os.ErrDeadlineExceeded)
			assert.Zero(t, peer.closed)

			n, err := conn.Read(actual)
			require.NoError(t, err)
			assert.Equal(t, "message", string(actual[:n]))
		})
	}
}

func TestSecureConnContinuesAfterAReadDeadline(t *testing.T) {
	client, server := securityLayerPipe(t, SecurityLayerConfidentiality, 0)

	frame, err := client.session.WrapWithSASLFraming([]byte("a message in parts"))
	require.NoError(t, err)

	actual := make([]byte, 64)

	for _, part := range [][]byte{frame[:0], frame[:2], frame[2:20]} {
		require.NoError(t, server.SetReadDeadline(time.Now().Add(50*time.Millisecond)))

		if len(part) > 0 {
			go func() { _, _ = client.conn.Write(part) }()
		}

		_, err = server.Read(actual)
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	}

	require.NoError(t, server.SetReadDeadline(time.Time{}))

	go func() { _, _ = client.conn.Write(frame[20:]) }()

	n, err := server.Read(actual)
	require.NoError(t, err)
	assert.Equal(t, "a message in parts", string(actual[:n]))
}

func TestSecureConnImplementsNetConn(t *testing.T) {
	initiator, _ := testSecurityLayerPair(t, etypeID.AES256_CTS_HMAC_SHA1_96, SecurityLayerIntegrity, 0)

	var conn net.Conn = NewSecureConn(&errConn{err: io.EOF}, initiator)
	assert.NotNil(t, conn)
}

func TestSecurityLayerSessionConcurrentWrap(t *testing.T) {
	initiator, acceptor := testSecurityLayerPair(t, etypeID.AES256_CTS_HMAC_SHA1_96, SecurityLayerConfidentiality, 0)

	const n = 64

	tokens := make([][]byte, n)

	var wg sync.WaitGroup

	for i := range n {
		wg.Go(func() {
			token, err := initiator.Wrap([]byte(strings.Repeat("m", i+1)))
			assert.NoError(t, err)

			tokens[i] = token
		})
	}

	wg.Wait()

	byteSeq := make(map[uint64][]byte, n)

	for _, token := range tokens {
		require.NotNil(t, token)

		byteSeq[binary.BigEndian.Uint64(token[8:16])] = token
	}

	require.Len(t, byteSeq, n, "each token must carry a distinct sequence number")

	for i := range uint64(n) {
		_, err := acceptor.Unwrap(byteSeq[i])
		require.NoError(t, err, "sequence number %d", i)
	}
}

// RFC 4121 Section 4.2.1 has 64 bits, which SequenceNumbersOf32Bits reduces.
func TestSecurityLayerSessionStopsBeforeNumbersOf32BitsRepeat(t *testing.T) {
	key := testSecurityLayerKey(t, etypeID.AES256_CTS_HMAC_SHA1_96)

	initiator, err := NewSecurityLayerSession(key, SecurityLayerConfidentiality, true, 0, InitialSendSequenceNumber(5), SequenceNumbersOf32Bits())
	require.NoError(t, err)

	acceptor, err := NewSecurityLayerSession(key, SecurityLayerConfidentiality, false, 0, InitialReceiveSequenceNumber(5), SequenceNumbersOf32Bits())
	require.NoError(t, err)

	first, err := initiator.Wrap([]byte("the first one"))
	require.NoError(t, err)

	_, err = acceptor.Unwrap(first)
	require.NoError(t, err)

	// All but one of the numbers are used up, and the last one is 4, as the first one was 5.
	initiator.sent, initiator.sendSeqNum = 1<<32-1, 4
	acceptor.received, acceptor.recvSeqNum = 1<<32-1, 4

	last, err := initiator.Wrap([]byte("the last one"))
	require.NoError(t, err)

	_, err = acceptor.Unwrap(last)
	require.NoError(t, err)

	_, err = initiator.Wrap([]byte("one too many"))
	require.ErrorIs(t, err, ErrSequenceNumbersExhausted)

	_, err = acceptor.Unwrap(first)
	assert.ErrorIs(t, err, ErrSequenceNumbersExhausted)
}

func TestSecurityLayerSessionInteroperability(t *testing.T) {
	fromAcceptor, err := hex.DecodeString(testChallengeFromAcceptor)
	require.NoError(t, err)

	fromInitiator, err := hex.DecodeString(testChallengeReplyFromInitiator)
	require.NoError(t, err)

	payload := []byte{0x01, 0x01, 0x00, 0x00}

	t.Run("ShouldUnwrapATokenFromTheAcceptor", func(t *testing.T) {
		s, err := NewSecurityLayerSession(getSessionKey(), SecurityLayerIntegrity, true, 0)
		require.NoError(t, err)

		actual, err := s.Unwrap(fromAcceptor)
		require.NoError(t, err)
		assert.Equal(t, payload, actual)
	})

	t.Run("ShouldWrapTheTokenTheInitiatorReplied", func(t *testing.T) {
		s, err := NewSecurityLayerSession(getSessionKey(), SecurityLayerIntegrity, true, 0)
		require.NoError(t, err)

		actual, err := s.Wrap(payload)
		require.NoError(t, err)
		assert.Equal(t, fromInitiator, actual)
	})

	t.Run("ShouldUnwrapTheTokenTheInitiatorReplied", func(t *testing.T) {
		s, err := NewSecurityLayerSession(getSessionKey(), SecurityLayerIntegrity, false, 0)
		require.NoError(t, err)

		actual, err := s.Unwrap(fromInitiator)
		require.NoError(t, err)
		assert.Equal(t, payload, actual)
	})
}

func testSecurityLayerKey(t *testing.T, id int32) types.EncryptionKey {
	t.Helper()

	et, err := crypto.GetEType(id)
	require.NoError(t, err)

	kv := make([]byte, et.GetKeyByteSize())
	for i := range kv {
		kv[i] = byte(i + 1)
	}

	return types.EncryptionKey{KeyType: id, KeyValue: et.RandomToKey(kv)}
}

func testSecurityLayerPair(t *testing.T, id int32, layer SecurityLayer, maxBufferSize int) (initiator, acceptor *SecurityLayerSession) {
	t.Helper()

	key := testSecurityLayerKey(t, id)

	initiator, err := NewSecurityLayerSession(key, layer, true, maxBufferSize, AllowSharedKeystream(), AllowReplayableIntegrity())
	require.NoError(t, err)

	acceptor, err = NewSecurityLayerSession(key, layer, false, maxBufferSize, AllowSharedKeystream(), AllowReplayableIntegrity())
	require.NoError(t, err)

	return initiator, acceptor
}

func rotateSecurityLayerToken(t *testing.T, token []byte, rrc uint16) []byte {
	t.Helper()

	data := token[HdrLen:]

	rotated := make([]byte, len(token))
	copy(rotated, token[:HdrLen])
	binary.BigEndian.PutUint16(rotated[6:8], rrc)

	if len(data) == 0 {
		return rotated
	}

	n := int(rrc) % len(data)
	copy(rotated[HdrLen:], data[len(data)-n:])
	copy(rotated[HdrLen+n:], data[:len(data)-n])

	return rotated
}

func securityLayerPipe(t *testing.T, layer SecurityLayer, maxBufferSize int) (client, server *SecureConn) {
	t.Helper()

	initiator, acceptor := testSecurityLayerPair(t, etypeID.AES256_CTS_HMAC_SHA1_96, layer, maxBufferSize)

	c, s := net.Pipe()

	t.Cleanup(func() {
		_ = c.Close()
		_ = s.Close()
	})

	return NewSecureConn(c, initiator), NewSecureConn(s, acceptor)
}

func zeroDeadline() time.Time {
	return time.Time{}
}

type errConn struct {
	net.Conn
	err error
}

func (c *errConn) Read([]byte) (int, error) { return 0, c.err }

func (c *errConn) Write([]byte) (int, error) { return 0, c.err }

func (c *errConn) Close() error { return nil }

type recordingConn struct {
	net.Conn
	r        io.Reader
	written  int
	closed   int
	writeErr error
}

func (c *recordingConn) Read(b []byte) (int, error) { return c.r.Read(b) }

func (c *recordingConn) Write(b []byte) (int, error) {
	if c.writeErr != nil {
		return 0, c.writeErr
	}

	c.written += len(b)

	return len(b), nil
}

func (c *recordingConn) Close() error {
	c.closed++

	return nil
}

type onceErrReader struct {
	r   io.Reader
	n   int
	err error
}

func (r *onceErrReader) Read(b []byte) (n int, err error) {
	if r.n > 0 {
		n, _ = r.r.Read(b[:min(r.n, len(b))])
		r.n = 0

		return n, r.err
	}

	return r.r.Read(b)
}

type readerConn struct {
	net.Conn
	r io.Reader
}

func (c *readerConn) Read(b []byte) (int, error) { return c.r.Read(b) }

func (c *readerConn) Write(b []byte) (int, error) { return len(b), nil }

func (c *readerConn) Close() error { return nil }
