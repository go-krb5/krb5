// SPDX-FileCopyrightText: 2018 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package gssapi

import (
	"encoding/binary"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/types"
)

func TestWrapTokenUnmarshal(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name         string
		have         string
		fromAcceptor bool
		expected     *WrapToken
		expectedErr  string
	}{
		{name: "ChallengeFromTheAcceptor", have: testChallengeFromAcceptor, fromAcceptor: true, expected: getChallengeReference()},
		{name: "ReplyFromTheInitiator", have: testChallengeReplyFromInitiator, fromAcceptor: false, expected: getResponseReference()},
		{name: "ShouldRejectAChallengeNotExpectedFromTheAcceptor", have: testChallengeFromAcceptor, fromAcceptor: false, expected: &WrapToken{}, expectedErr: "unexpected acceptor flag is set: not expecting a token from the acceptor"},
		{name: "ShouldRejectAReplyExpectedFromTheAcceptor", have: testChallengeReplyFromInitiator, fromAcceptor: true, expected: &WrapToken{}, expectedErr: "expected acceptor flag is not set: expecting a token from the acceptor, not the initiator"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			b, err := hex.DecodeString(tc.have)
			require.NoError(t, err)

			var wt WrapToken

			err = wt.Unmarshal(b, tc.fromAcceptor)

			if tc.expectedErr != "" {
				assert.EqualError(t, err, tc.expectedErr)
			} else {
				assert.NoError(t, err)
			}

			assert.Equal(t, tc.expected, &wt)
		})
	}
}

func TestWrapTokenVerify(t *testing.T) {
	t.Parallel()

	wrongKeyVal, err := hex.DecodeString("14f9bde6b50ec508201a97f74c4effff")
	require.NoError(t, err)

	badKey := types.EncryptionKey{
		KeyType:  sessionKeyType,
		KeyValue: wrongKeyVal,
	}

	testCases := []struct {
		name         string
		have         string
		fromAcceptor bool
		key          types.EncryptionKey
		usage        uint32
		expected     bool
		expectedErr  string
	}{
		{name: "ChallengeFromTheAcceptor", have: testChallengeFromAcceptor, fromAcceptor: true, key: getSessionKey(), usage: acceptorSeal, expected: true},
		{name: "ReplyFromTheInitiator", have: testChallengeReplyFromInitiator, fromAcceptor: false, key: getSessionKey(), usage: initiatorSeal, expected: true},
		{name: "ShouldRejectAnotherKeyUsage", have: testChallengeFromAcceptor, fromAcceptor: true, key: getSessionKey(), usage: initiatorSeal, expectedErr: "checksum mismatch"},
		{name: "ShouldRejectAnotherKey", have: testChallengeFromAcceptor, fromAcceptor: true, key: badKey, usage: acceptorSeal, expectedErr: "checksum mismatch"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			b, err := hex.DecodeString(tc.have)
			require.NoError(t, err)

			var wt WrapToken

			require.NoError(t, wt.Unmarshal(b, tc.fromAcceptor))

			ok, err := wt.Verify(tc.key, tc.usage)

			if tc.expectedErr != "" {
				assert.ErrorContains(t, err, tc.expectedErr)
			} else {
				assert.NoError(t, err)
			}

			assert.Equal(t, tc.expected, ok)
		})
	}
}

func TestWrapTokenMarshal(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name        string
		have        *WrapToken
		expected    string
		expectedErr string
	}{
		{name: "ChallengeFromTheAcceptor", have: getChallengeReference(), expected: testChallengeFromAcceptor},
		{name: "ReplyFromTheInitiator", have: getResponseReference(), expected: testChallengeReplyFromInitiator},
		{name: "ShouldRejectAMissingChecksum", have: getResponseReferenceNoChkSum(), expectedErr: "checksum has not been set"},
		{name: "ShouldRejectAMissingPayload", have: &WrapToken{EC: 12, Checksum: getResponseReference().Checksum}, expectedErr: "payload has not been set"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			b, err := tc.have.Marshal()

			if tc.expectedErr != "" {
				assert.EqualError(t, err, tc.expectedErr)
				assert.Nil(t, b)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.expected, hex.EncodeToString(b))
		})
	}
}

func TestNewInitiatorTokenSignatureAndMarshalling(t *testing.T) {
	t.Parallel()

	token, tErr := NewInitiatorWrapToken([]byte{0x01, 0x01, 0x00, 0x00}, getSessionKey())
	assert.Nil(t, tErr)
	assert.Equal(t, getResponseReference(), token)
}

func getSessionKey() types.EncryptionKey {
	key, _ := hex.DecodeString(sessionKey)

	return types.EncryptionKey{
		KeyType:  sessionKeyType,
		KeyValue: key,
	}
}

func getChallengeReference() *WrapToken {
	challenge, _ := hex.DecodeString(testChallengeFromAcceptor)

	return &WrapToken{
		Flags:     0x01,
		EC:        12,
		RRC:       0,
		SndSeqNum: binary.BigEndian.Uint64(challenge[8:16]),
		Payload:   []byte{0x01, 0x01, 0x00, 0x00},
		Checksum:  challenge[20:32],
	}
}

func getResponseReference() *WrapToken {
	response, _ := hex.DecodeString(testChallengeReplyFromInitiator)

	return &WrapToken{
		Flags:     0x00,
		EC:        12,
		RRC:       0,
		SndSeqNum: 0,
		Payload:   []byte{0x01, 0x01, 0x00, 0x00},
		Checksum:  response[20:32],
	}
}

func getResponseReferenceNoChkSum() *WrapToken {
	r := getResponseReference()
	r.Checksum = nil

	return r
}
