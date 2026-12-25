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

	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/types"
)

const (
	testMICPayload = "deadbeef"
	// What a kerberized server might send.
	testMICChallengeFromAcceptor = "040401ffffffffff00000000575e85d6c34d12ba3e5b1b1310cd9cb3"
	// What an initiator client could reply.
	testMICChallengeReplyFromInitiator = "040400ffffffffff00000000000000009649ca09d2f1bc51ff6e5ca3"

	acceptorSign  = keyusage.GSSAPI_ACCEPTOR_SIGN
	initiatorSign = keyusage.GSSAPI_INITIATOR_SIGN
)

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

func TestUnmarshal_MICChallenge(t *testing.T) {
	t.Parallel()

	challenge, _ := hex.DecodeString(testMICChallengeFromAcceptor)

	var mt MICToken

	err := mt.Unmarshal(challenge, true)
	assert.Nil(t, err)
	assert.Equal(t, getMICChallengeReference(), &mt)
}

func TestUnmarshalFailure_MICChallenge(t *testing.T) {
	t.Parallel()

	challenge, _ := hex.DecodeString(testMICChallengeFromAcceptor)

	var mt MICToken

	err := mt.Unmarshal(challenge, false)
	assert.NotNil(t, err)
	assert.Nil(t, mt.Payload)
	assert.Nil(t, mt.Checksum)
	assert.Equal(t, byte(0x00), mt.Flags)
	assert.Equal(t, uint64(0), mt.SndSeqNum)
}

func TestUnmarshal_MICChallengeReply(t *testing.T) {
	t.Parallel()

	response, _ := hex.DecodeString(testMICChallengeReplyFromInitiator)

	var mt MICToken

	err := mt.Unmarshal(response, false)
	assert.Nil(t, err)
	assert.Equal(t, getMICResponseReference(), &mt)
}

func TestUnmarshalFailure_MICChallengeReply(t *testing.T) {
	t.Parallel()

	response, _ := hex.DecodeString(testMICChallengeReplyFromInitiator)

	var mt MICToken

	err := mt.Unmarshal(response, true)
	assert.NotNil(t, err)
	assert.Nil(t, mt.Payload)
	assert.Nil(t, mt.Checksum)
	assert.Equal(t, byte(0x00), mt.Flags)
	assert.Equal(t, uint64(0), mt.SndSeqNum)
}

func TestMICChallengeChecksumVerification(t *testing.T) {
	t.Parallel()

	challenge, _ := hex.DecodeString(testMICChallengeFromAcceptor)

	var mt MICToken
	require.NoError(t, mt.Unmarshal(challenge, true))
	mt.Payload, _ = hex.DecodeString(testMICPayload)
	challengeOk, cErr := mt.Verify(getSessionKey(), acceptorSign)
	assert.Nil(t, cErr)
	assert.True(t, challengeOk)
}

func TestMICResponseChecksumVerification(t *testing.T) {
	t.Parallel()

	reply, _ := hex.DecodeString(testMICChallengeReplyFromInitiator)

	var mt MICToken
	require.NoError(t, mt.Unmarshal(reply, false))
	mt.Payload, _ = hex.DecodeString(testMICPayload)
	replyOk, rErr := mt.Verify(getSessionKey(), initiatorSign)
	assert.Nil(t, rErr)
	assert.True(t, replyOk)
}

func TestMICChecksumVerificationFailure(t *testing.T) {
	t.Parallel()

	challenge, _ := hex.DecodeString(testMICChallengeFromAcceptor)

	var mt MICToken
	require.NoError(t, mt.Unmarshal(challenge, true))

	// Test a failure with the correct key but wrong keyusage:.
	challengeOk, cErr := mt.Verify(getSessionKey(), initiatorSign)
	assert.NotNil(t, cErr)
	assert.False(t, challengeOk)

	wrongKeyVal, _ := hex.DecodeString("14f9bde6b50ec508201a97f74c4effff")
	badKey := types.EncryptionKey{
		KeyType:  sessionKeyType,
		KeyValue: wrongKeyVal,
	}
	// Test a failure with the wrong key but correct keyusage:.
	wrongKeyOk, wkErr := mt.Verify(badKey, acceptorSign)
	assert.NotNil(t, wkErr)
	assert.False(t, wrongKeyOk)
}

func TestMarshal_MICChallenge(t *testing.T) {
	t.Parallel()

	bytes, _ := getMICChallengeReference().Marshal()
	assert.Equal(t, testMICChallengeFromAcceptor, hex.EncodeToString(bytes),
		"Marshalling did not yield the expected result.")
}

func TestMarshal_MICChallengeReply(t *testing.T) {
	t.Parallel()

	bytes, _ := getMICResponseReference().Marshal()
	assert.Equal(t, testMICChallengeReplyFromInitiator, hex.EncodeToString(bytes),
		"Marshalling did not yield the expected result.")
}

func TestMarshal_MICFailures(t *testing.T) {
	t.Parallel()

	noChkSum := getMICResponseReferenceNoChkSum()
	chkBytes, chkErr := noChkSum.Marshal()
	assert.Nil(t, chkBytes)
	assert.NotNil(t, chkErr)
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
