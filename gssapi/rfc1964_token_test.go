// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package gssapi

import (
	"bytes"
	"crypto/subtle"
	"fmt"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/iana/etypeID"
)

func TestMITRFC1964Tokens(t *testing.T) {
	for _, f := range mitFixtures(t) {
		if f.Protocol != 0 {
			continue
		}

		t.Run(f.name(), func(t *testing.T) {
			next := map[string]uint32{}

			for i, tok := range f.Tokens {
				fromAcceptor := tok.Sender != mitSenderInitiator

				var seq uint32

				if tok.Kind == mitKindMIC {
					actual, err := VerifyRFC1964MIC(tok.bytes(t), tok.message(t), f.key(), fromAcceptor)
					require.NoError(t, err, "token %d", i)

					ours, err := NewRFC1964MIC(tok.message(t), f.key(), fromAcceptor, actual)
					require.NoError(t, err)
					assert.Equal(t, tok.bytes(t), ours, "token %d", i)

					seq = actual
				} else {
					message, sealed, actual, err := unwrapRFC1964(tok.bytes(t), f.key(), fromAcceptor)
					require.NoError(t, err, "token %d", i)
					assert.Equal(t, tok.message(t), message, "token %d", i)
					assert.Equal(t, tok.Conf, sealed, "token %d", i)

					ours, err := wrapRFC1964(message, f.key(), fromAcceptor, sealed, actual)
					require.NoError(t, err)
					assert.Len(t, ours, len(tok.bytes(t)), "token %d", i)

					seq = actual
				}

				if expected, ok := next[tok.Sender]; ok {
					assert.Equal(t, expected, seq, "token %d", i)
				}

				next[tok.Sender] = seq + 1
			}
		})
	}
}

func TestRFC1964SessionRefuses(t *testing.T) {
	testCases := []struct {
		name     string
		have     func(t *testing.T, initiator, acceptor *SecurityLayerSession) []byte
		expected string
	}{
		{
			name: "Reflected",
			have: func(t *testing.T, _, acceptor *SecurityLayerSession) []byte {
				return wrapped(t, acceptor)
			},
			expected: "the RFC 1964 token is not from the other end of the context",
		},
		{
			name: "OutOfSequence",
			have: func(t *testing.T, initiator, acceptor *SecurityLayerSession) []byte {
				token := wrapped(t, initiator)
				_, err := acceptor.Unwrap(token)
				require.NoError(t, err)

				return token
			},
			expected: "wrap token sequence number 0 is out of sequence, expected 1",
		},
		{
			name: "Tampered",
			have: func(t *testing.T, initiator, _ *SecurityLayerSession) []byte {
				token := wrapped(t, initiator)
				token[len(token)-1] ^= 1

				return token
			},
			expected: "the checksum of the RFC 1964 wrap token does not verify",
		},
		{
			name: "NotSealed",
			have: func(t *testing.T, initiator, _ *SecurityLayerSession) []byte {
				token, err := wrapRFC1964([]byte("hello"), initiator.key, false, false, 0)
				require.NoError(t, err)

				return token
			},
			expected: "wrap token does not match the negotiated confidentiality security layer: it is not sealed",
		},
		{
			name: "MIC",
			have: func(t *testing.T, initiator, _ *SecurityLayerSession) []byte {
				token, err := NewRFC1964MIC([]byte("hello"), initiator.key, false, 0)
				require.NoError(t, err)

				return token
			},
			expected: "wrong Token ID. Expected 0201, was 0101",
		},
	}

	for _, id := range []int32{etypeID.DES3_CBC_SHA1_KD, etypeID.RC4_HMAC} {
		for _, tc := range testCases {
			t.Run(strconv.Itoa(int(id))+"/"+tc.name, func(t *testing.T) {
				initiator, acceptor := testSecurityLayerPair(t, id, SecurityLayerConfidentiality, 0)

				_, err := acceptor.Unwrap(tc.have(t, initiator, acceptor))
				assert.EqualError(t, err, tc.expected)
			})
		}

		t.Run(strconv.Itoa(int(id))+"/Truncated", func(t *testing.T) {
			initiator, acceptor := testSecurityLayerPair(t, id, SecurityLayerConfidentiality, 0)
			token := wrapped(t, initiator)

			for n := range token {
				_, err := acceptor.Unwrap(bytes.Clone(token[:n]))
				assert.Error(t, err, "%d bytes", n)
			}
		})
	}
}

// RFC 4757 Section 7.3.
func TestNewSecurityLayerSessionRC4(t *testing.T) {
	testCases := []struct {
		name     string
		etype    int32
		layer    SecurityLayer
		have     []SecurityLayerOption
		expected error
	}{
		{name: "NoNumbers", etype: etypeID.RC4_HMAC, layer: SecurityLayerConfidentiality, expected: ErrSharedKeystream},
		{name: "OnlySend", etype: etypeID.RC4_HMAC, layer: SecurityLayerConfidentiality, have: []SecurityLayerOption{InitialSendSequenceNumber(7)}, expected: ErrSharedKeystream},
		{name: "OnlyReceive", etype: etypeID.RC4_HMAC, layer: SecurityLayerConfidentiality, have: []SecurityLayerOption{InitialReceiveSequenceNumber(7)}, expected: ErrSharedKeystream},
		{name: "Equal", etype: etypeID.RC4_HMAC, layer: SecurityLayerConfidentiality, have: []SecurityLayerOption{InitialSendSequenceNumber(7), InitialReceiveSequenceNumber(7)}, expected: ErrSharedKeystream},
		{name: "EqualIn32Bits", etype: etypeID.RC4_HMAC, layer: SecurityLayerConfidentiality, have: []SecurityLayerOption{InitialSendSequenceNumber(7), InitialReceiveSequenceNumber(1<<32 + 7)}, expected: ErrSharedKeystream},
		{name: "Different", etype: etypeID.RC4_HMAC, layer: SecurityLayerConfidentiality, have: []SecurityLayerOption{InitialSendSequenceNumber(7), InitialReceiveSequenceNumber(900)}},
		{name: "Allowed", etype: etypeID.RC4_HMAC, layer: SecurityLayerConfidentiality, have: []SecurityLayerOption{AllowSharedKeystream()}},
		{name: "Integrity", etype: etypeID.RC4_HMAC, layer: SecurityLayerIntegrity, expected: ErrReplayableIntegrity},
		{name: "IntegrityAllowed", etype: etypeID.RC4_HMAC, layer: SecurityLayerIntegrity, have: []SecurityLayerOption{AllowReplayableIntegrity()}},
		{name: "IntegrityTripleDES", etype: etypeID.DES3_CBC_SHA1_KD, layer: SecurityLayerIntegrity},
		{name: "IntegrityAES", etype: etypeID.AES256_CTS_HMAC_SHA1_96, layer: SecurityLayerIntegrity},
		{name: "TripleDES", etype: etypeID.DES3_CBC_SHA1_KD, layer: SecurityLayerConfidentiality},
		{name: "AES", etype: etypeID.AES256_CTS_HMAC_SHA1_96, layer: SecurityLayerConfidentiality},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewSecurityLayerSession(testSecurityLayerKey(t, tc.etype), tc.layer, true, 0, tc.have...)
			assert.ErrorIs(t, err, tc.expected)
		})
	}
}

// RFC 4757 Section 7.3.
func TestSecurityLayerSessionKeystream(t *testing.T) {
	request, response := bytes.Repeat([]byte("request "), 8), bytes.Repeat([]byte("response"), 8)

	combined := make([]byte, len(request))
	subtle.XORBytes(combined, request, response)

	testCases := []struct {
		name     string
		have     uint64
		expected bool
	}{
		{name: "DifferentNumbers", have: 900},
		{name: "EqualNumbers", have: 7, expected: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			key := testSecurityLayerKey(t, etypeID.RC4_HMAC)

			initiator, err := NewSecurityLayerSession(key, SecurityLayerConfidentiality, true, 0,
				InitialSendSequenceNumber(7), InitialReceiveSequenceNumber(tc.have), AllowSharedKeystream())
			require.NoError(t, err)

			acceptor, err := NewSecurityLayerSession(key, SecurityLayerConfidentiality, false, 0,
				InitialSendSequenceNumber(tc.have), InitialReceiveSequenceNumber(7), AllowSharedKeystream())
			require.NoError(t, err)

			sent, err := initiator.Wrap(request)
			require.NoError(t, err)

			received, err := acceptor.Wrap(response)
			require.NoError(t, err)

			actual := make([]byte, len(sent))
			subtle.XORBytes(actual, sent, received)
			assert.Equal(t, tc.expected, bytes.Contains(actual, combined))
		})
	}
}

func TestRFC1964SessionStopsBeforeItsSequenceNumbersRepeat(t *testing.T) {
	testCases := []struct {
		name     string
		etype    int32
		send     uint64
		receive  uint64
		have     []SecurityLayerOption
		expected uint64
	}{
		// RFC 4757 Section 7.3: the key of a message only depends on the sequence number, which both ends count.
		{name: "RC4UpToThePeersNumber", etype: etypeID.RC4_HMAC, send: 7, receive: 900, expected: 893},
		{name: "RC4AroundTheEnd", etype: etypeID.RC4_HMAC, send: 1<<32 - 2, receive: 3, expected: 5},
		{name: "RC4Allowed", etype: etypeID.RC4_HMAC, send: 7, receive: 900, have: []SecurityLayerOption{AllowSharedKeystream()}, expected: 1 << 32},
		{name: "TripleDES", etype: etypeID.DES3_CBC_SHA1_KD, send: 7, receive: 900, expected: 1 << 32},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			opts := append([]SecurityLayerOption{InitialSendSequenceNumber(tc.send), InitialReceiveSequenceNumber(tc.receive)}, tc.have...)

			s, err := NewSecurityLayerSession(testSecurityLayerKey(t, tc.etype), SecurityLayerConfidentiality, true, 0, opts...)
			require.NoError(t, err)

			s.sent = tc.expected - 1

			_, err = s.Wrap([]byte("the last one"))
			require.NoError(t, err)

			_, err = s.Wrap([]byte("one too many"))
			assert.ErrorIs(t, err, ErrSequenceNumbersExhausted)
		})
	}
}

func TestRFC1964SessionRefusesMoreMessagesThanItHasSequenceNumbers(t *testing.T) {
	initiator, acceptor := testSecurityLayerPair(t, etypeID.RC4_HMAC, SecurityLayerConfidentiality, 0)
	acceptor.received = 1<<32 - 1

	token, err := initiator.Wrap([]byte("the last one"))
	require.NoError(t, err)

	_, err = acceptor.Unwrap(token)
	require.NoError(t, err)

	token, err = initiator.Wrap([]byte("one too many"))
	require.NoError(t, err)

	_, err = acceptor.Unwrap(token)
	assert.ErrorIs(t, err, ErrSequenceNumbersExhausted)
}

func TestRFC1964TokensNeedARegisteredEType(t *testing.T) {
	testCases := []struct {
		name     string
		have     int32
		register func()
	}{
		{name: "RC4", have: etypeID.RC4_HMAC, register: crypto.RegisterDeprecatedRC4HMAC},
		{name: "TripleDES", have: etypeID.DES3_CBC_SHA1_KD, register: crypto.RegisterDeprecatedDes3CbcSha1Kd},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			key, payload := testSecurityLayerKey(t, tc.have), []byte("payload")

			mic, err := NewRFC1964MIC(payload, key, false, 1)
			require.NoError(t, err)

			wrap, err := wrapRFC1964(payload, key, false, true, 1)
			require.NoError(t, err)

			crypto.DeleteEType(tc.have)
			t.Cleanup(tc.register)

			expected := fmt.Sprintf("unknown or unsupported EType: %d", tc.have)

			_, err = NewRFC1964MIC(payload, key, false, 1)
			assert.ErrorContains(t, err, expected)

			_, err = VerifyRFC1964MIC(mic, payload, key, false)
			assert.ErrorContains(t, err, expected)

			_, err = wrapRFC1964(payload, key, false, true, 1)
			assert.ErrorContains(t, err, expected)

			_, _, _, err = unwrapRFC1964(wrap, key, false)
			assert.ErrorContains(t, err, expected)

			_, err = NewSecurityLayerSession(key, SecurityLayerConfidentiality, true, 0, AllowSharedKeystream())
			assert.ErrorContains(t, err, expected)
		})
	}
}

func FuzzUnwrapRFC1964(f *testing.F) {
	f.Add([]byte{0x60, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02}, true)

	f.Fuzz(func(t *testing.T, token []byte, rc4 bool) {
		id := etypeID.DES3_CBC_SHA1_KD
		if rc4 {
			id = etypeID.RC4_HMAC
		}

		_, _, _, err := unwrapRFC1964(token, testSecurityLayerKey(t, id), false)
		assert.Error(t, err)
	})
}

func wrapped(t *testing.T, s *SecurityLayerSession) []byte {
	t.Helper()

	token, err := s.Wrap([]byte("hello"))
	require.NoError(t, err)

	return token
}
