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

func TestMICTokenUnmarshal(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name         string
		have         string
		fromAcceptor bool
		expected     *MICToken
		expectedErr  string
	}{
		{name: "ChallengeFromTheAcceptor", have: testMICChallengeFromAcceptor, fromAcceptor: true, expected: getMICChallengeReference()},
		{name: "ReplyFromTheInitiator", have: testMICChallengeReplyFromInitiator, fromAcceptor: false, expected: getMICResponseReference()},
		{name: "ShouldRejectAChallengeNotExpectedFromTheAcceptor", have: testMICChallengeFromAcceptor, fromAcceptor: false, expected: &MICToken{}, expectedErr: "unexpected acceptor flag is set: not expecting a token from the acceptor"},
		{name: "ShouldRejectAReplyExpectedFromTheAcceptor", have: testMICChallengeReplyFromInitiator, fromAcceptor: true, expected: &MICToken{}, expectedErr: "unexpected acceptor flag is not set: expecting a token from the acceptor, not in the initiator"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			b, err := hex.DecodeString(tc.have)
			require.NoError(t, err)

			var mt MICToken

			err = mt.Unmarshal(b, tc.fromAcceptor)

			if tc.expectedErr != "" {
				assert.EqualError(t, err, tc.expectedErr)
			} else {
				assert.NoError(t, err)
			}

			assert.Equal(t, tc.expected, &mt)
		})
	}
}

func TestMICTokenVerify(t *testing.T) {
	t.Parallel()

	wrongKeyVal, err := hex.DecodeString("14f9bde6b50ec508201a97f74c4effff")
	require.NoError(t, err)

	badKey := types.EncryptionKey{
		KeyType:  sessionKeyType,
		KeyValue: wrongKeyVal,
	}

	payload, err := hex.DecodeString(testMICPayload)
	require.NoError(t, err)

	testCases := []struct {
		name         string
		have         string
		fromAcceptor bool
		payload      []byte
		key          types.EncryptionKey
		usage        uint32
		expected     bool
		expectedErr  string
	}{
		{name: "ChallengeFromTheAcceptor", have: testMICChallengeFromAcceptor, fromAcceptor: true, payload: payload, key: getSessionKey(), usage: acceptorSign, expected: true},
		{name: "ReplyFromTheInitiator", have: testMICChallengeReplyFromInitiator, fromAcceptor: false, payload: payload, key: getSessionKey(), usage: initiatorSign, expected: true},
		{name: "ShouldRejectAnotherKeyUsage", have: testMICChallengeFromAcceptor, fromAcceptor: true, payload: payload, key: getSessionKey(), usage: initiatorSign, expectedErr: "checksum mismatch"},
		{name: "ShouldRejectAnotherKey", have: testMICChallengeFromAcceptor, fromAcceptor: true, payload: payload, key: badKey, usage: acceptorSign, expectedErr: "checksum mismatch"},
		{name: "ShouldRejectAMissingPayload", have: testMICChallengeFromAcceptor, fromAcceptor: true, key: getSessionKey(), usage: initiatorSign, expectedErr: "cannot compute checksum with uninitialized payload"},
		{name: "ShouldRejectAMissingPayloadWithAnotherKey", have: testMICChallengeFromAcceptor, fromAcceptor: true, key: badKey, usage: acceptorSign, expectedErr: "cannot compute checksum with uninitialized payload"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			b, err := hex.DecodeString(tc.have)
			require.NoError(t, err)

			var mt MICToken

			require.NoError(t, mt.Unmarshal(b, tc.fromAcceptor))

			mt.Payload = tc.payload

			ok, err := mt.Verify(tc.key, tc.usage)

			if tc.expectedErr != "" {
				assert.ErrorContains(t, err, tc.expectedErr)
			} else {
				assert.NoError(t, err)
			}

			assert.Equal(t, tc.expected, ok)
		})
	}
}

func TestMICTokenMarshal(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name        string
		have        *MICToken
		expected    string
		expectedErr string
	}{
		{name: "ChallengeFromTheAcceptor", have: getMICChallengeReference(), expected: testMICChallengeFromAcceptor},
		{name: "ReplyFromTheInitiator", have: getMICResponseReference(), expected: testMICChallengeReplyFromInitiator},
		{name: "ShouldRejectAMissingChecksum", have: getMICResponseReferenceNoChkSum(), expectedErr: "checksum has not been set"},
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

func TestNewInitiatorMICTokenSignatureAndMarshalling(t *testing.T) {
	t.Parallel()

	bytes, _ := hex.DecodeString(testMICPayload)
	token, tErr := NewInitiatorMICToken(bytes, getSessionKey())
	token.Payload = nil

	assert.Nil(t, tErr)
	assert.Equal(t, getMICResponseReference(), token)
}

func TestMICTokenUnmarshalShouldRefuseTheSealedFlag(t *testing.T) {
	t.Parallel()

	challenge, err := hex.DecodeString(testMICChallengeFromAcceptor)
	require.NoError(t, err)

	challenge[2] |= MICTokenFlagSealed

	var mt MICToken

	assert.Error(t, mt.Unmarshal(challenge, true), "a MIC token carrying the Sealed flag must be refused")
	assert.Nil(t, mt.Checksum, "nothing may be read out of a token that was refused")
}

func getMICChallengeReference() *MICToken {
	challenge, _ := hex.DecodeString(testMICChallengeFromAcceptor)

	return &MICToken{
		Flags:     MICTokenFlagSentByAcceptor,
		SndSeqNum: binary.BigEndian.Uint64(challenge[8:16]),
		Payload:   nil,
		Checksum:  challenge[16:],
	}
}

func getMICResponseReference() *MICToken {
	response, _ := hex.DecodeString(testMICChallengeReplyFromInitiator)

	return &MICToken{
		Flags:     0x00,
		SndSeqNum: 0,
		Payload:   nil,
		Checksum:  response[16:],
	}
}

func getMICResponseReferenceNoChkSum() *MICToken {
	r := getMICResponseReference()
	r.Checksum = nil

	return r
}
