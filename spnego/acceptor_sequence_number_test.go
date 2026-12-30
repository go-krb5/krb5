// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package spnego

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
)

func TestAPRepTokenChoosesItsOwnSequenceNumber(t *testing.T) {
	t.Parallel()

	key := mutualSessionKey(0x51)

	mt, auth := verifiedAPREQ(t, key)

	enc := apRepSequencePart(t, mt, key)
	assert.NotEqual(t, auth.SeqNumber, enc.SequenceNumber)
	assert.GreaterOrEqual(t, enc.SequenceNumber, int64(0))
	assert.LessOrEqual(t, enc.SequenceNumber, int64(0x3fffffff))
	assert.Equal(t, enc.SequenceNumber, apRepSequencePart(t, mt, key).SequenceNumber)

	other, _ := verifiedAPREQ(t, key)
	other.APReq.Authenticator = mt.APReq.Authenticator

	assert.NotEqual(t, enc.SequenceNumber, apRepSequencePart(t, other, key).SequenceNumber)
}

func TestAPRepTokenChoosesASequenceNumberWhenTheInitiatorSentNone(t *testing.T) {
	t.Parallel()

	key := mutualSessionKey(0x52)

	mt, _ := verifiedAPREQ(t, key)
	mt.APReq.Authenticator.SeqNumber = 0

	seq, err := mt.apRepSequenceNumber()
	require.NoError(t, err)
	assert.Equal(t, seq, apRepSequencePart(t, mt, key).SequenceNumber)
}

func TestAcceptorSequenceNumberFollowsTheAPRep(t *testing.T) {
	t.Parallel()

	key := mutualSessionKey(0x53)

	mt, _ := verifiedAPREQ(t, key)

	seq, err := mt.acceptorSequenceNumber()
	require.NoError(t, err)
	assert.Equal(t, apRepSequencePart(t, mt, key).SequenceNumber, seq)

	nm := mutualAPREQ(t, false, false)

	seq, err = nm.acceptorSequenceNumber()
	require.NoError(t, err)
	assert.Equal(t, nm.APReq.Authenticator.SeqNumber, seq)
}

func TestSPNEGOKRB5AuthenticateSendsItsMechListMICWithTheAcceptorSequenceNumber(t *testing.T) {
	t.Parallel()

	imp, _ := impersonation(t)
	init := SPNEGOClient(kdclessClient(t), impersonationSPN, OnBehalfOf(imp), MutualAuthentication())

	ct, err := init.InitSecContext()
	require.NoError(t, err)

	n := ct.(*SPNEGOToken).NegTokenInit
	n.MechTypes = append(n.MechTypes, oidNTLMSSP)
	init.mechTypes = n.MechTypes

	payload, err := mechListMICPayload(nil, n.MechTypes)
	require.NoError(t, err)

	n.MechListMIC, err = newMechListMIC(payload, imp.SessionKey, false)
	require.NoError(t, err)

	resp := negotiateOverHTTP(t, testKeytab(t), n)
	require.Equal(t, http.StatusOK, resp.Code, "body: %s", resp.Body.String())

	nt := negTokenRespFromHeader(t, resp.Header().Get(HTTPHeaderAuthResponse))
	require.NotEmpty(t, nt.MechListMIC)

	b, err := nt.Marshal()
	require.NoError(t, err)
	require.NoError(t, init.VerifyMutual(b))

	seq, err := verifyMechListMIC(nt.MechListMIC, payload, init.sessionKey, true, false)
	require.NoError(t, err)
	assert.Equal(t, init.acceptorSeqNum, seq+1)
	assert.NotEqual(t, init.sentSeqNum, seq)
}

func apRepSequencePart(t *testing.T, mt *KRB5Token, key types.EncryptionKey) messages.EncAPRepPart {
	t.Helper()

	b, err := mt.APRepToken()
	require.NoError(t, err)

	var rep KRB5Token

	require.NoError(t, rep.Unmarshal(b))

	plain, err := crypto.DecryptEncPart(rep.APRep.EncPart, key, keyusage.AP_REP_ENCPART)
	require.NoError(t, err)

	var enc messages.EncAPRepPart

	require.NoError(t, enc.Unmarshal(plain))

	return enc
}
