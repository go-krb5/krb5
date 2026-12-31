// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package spnego

import (
	"encoding/hex"
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/asn1tools"
	"github.com/go-krb5/krb5/client"
	"github.com/go-krb5/krb5/credentials"
	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/gssapi"
	"github.com/go-krb5/krb5/iana"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/iana/flags"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/iana/msgtype"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/internal/fixture"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
)

func TestAPRepTokenAnswersAVerifiedAPREQ(t *testing.T) {
	t.Parallel()

	key := mutualSessionKey(0x11)
	mt, auth := verifiedAPREQ(t, key)

	b, err := mt.APRepToken()
	require.NoError(t, err)
	require.NotEmpty(t, b)

	var rep KRB5Token

	require.NoError(t, rep.Unmarshal(b))
	assert.Equal(t, []byte{2, 0}, rep.tokID)
	assert.Equal(t, msgtype.KRB_AP_REP, rep.APRep.MsgType)
	assert.Equal(t, iana.PVNO, rep.APRep.PVNO)
	assert.Equal(t, key.KeyType, rep.APRep.EncPart.EType)

	plain, err := crypto.DecryptEncPart(rep.APRep.EncPart, key, keyusage.AP_REP_ENCPART)
	require.NoError(t, err)

	var enc messages.EncAPRepPart

	require.NoError(t, enc.Unmarshal(plain))
	assert.Equal(t, auth.CTime.Unix(), enc.CTime.Unix())
	assert.Equal(t, auth.Cusec, enc.Cusec)
}

func TestAPRepTokenIsUnreadableWithoutTheSessionKey(t *testing.T) {
	t.Parallel()

	key := mutualSessionKey(0x22)
	mt, _ := verifiedAPREQ(t, key)

	b, err := mt.APRepToken()
	require.NoError(t, err)

	var rep KRB5Token

	require.NoError(t, rep.Unmarshal(b))

	_, err = crypto.DecryptEncPart(rep.APRep.EncPart, mutualSessionKey(0x33), keyusage.AP_REP_ENCPART)
	assert.Error(t, err, "the AP-REP decrypted under a key that never saw this ticket")
}

func TestAPRepTokenRefusesATokenItCannotAnswer(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name       string
		tokID      string
		sessionKey types.EncryptionKey
		expected   string
	}{
		{name: "UndecryptedTicket", tokID: TOK_ID_KRB_AP_REQ, expected: "session key"},
		{name: "NotAnAPREQ", tokID: TOK_ID_KRB_AP_REP, sessionKey: mutualSessionKey(0x55), expected: "AP-REQ"},
		{name: "UnsupportedEnctype", tokID: TOK_ID_KRB_AP_REQ, sessionKey: types.EncryptionKey{KeyType: 9999, KeyValue: make([]byte, 32)}, expected: "encrypt"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tokID, err := hex.DecodeString(tc.tokID)
			require.NoError(t, err)

			mt, _ := verifiedAPREQ(t, mutualSessionKey(0x55))
			mt.tokID = tokID
			mt.APReq.Ticket.DecryptedEncPart.Key = tc.sessionKey

			_, err = mt.APRepToken()
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.expected)
		})
	}
}

func TestKRB5TokenMarshalsAnAPRep(t *testing.T) {
	t.Parallel()

	key := mutualSessionKey(0x66)
	ed, err := crypto.GetEncryptedData([]byte("payload"), key, keyusage.AP_REP_ENCPART, 0)
	require.NoError(t, err)

	rep := KRB5Token{
		OID:   gssapi.OIDKRB5.OID(),
		APRep: messages.APRep{PVNO: iana.PVNO, MsgType: msgtype.KRB_AP_REP, EncPart: ed},
	}
	rep.tokID, _ = hex.DecodeString(TOK_ID_KRB_AP_REP)

	b, err := rep.Marshal()
	require.NoError(t, err)

	var back KRB5Token

	require.NoError(t, back.Unmarshal(b))
	assert.Equal(t, msgtype.KRB_AP_REP, back.APRep.MsgType)
}

func TestResponseTokenCarriesAnAPRepOnlyWhenTheAPREQAsks(t *testing.T) {
	t.Parallel()

	verified, _ := verifiedAPREQ(t, mutualSessionKey(0x77))

	testCases := []struct {
		name     string
		have     NegTokenInit
		expected bool
	}{
		{name: "Asked", have: NegTokenInit{mechToken: verified}, expected: true},
		{name: "NotAsked", have: NegTokenInit{mechToken: mutualAPREQ(t, false, false)}, expected: false},
		{
			name:     "AskedWithReqFlagsWithoutMutual",
			have:     NegTokenInit{ReqFlags: asn1.BitString{Bytes: []byte{0x80}, BitLength: 8}, mechToken: mutualAPREQ(t, true, true)},
			expected: true,
		},
		{
			name:     "NotAskedWithReqFlagsWithMutual",
			have:     NegTokenInit{ReqFlags: asn1.BitString{Bytes: []byte{0x40}, BitLength: 8}, mechToken: mutualAPREQ(t, false, false)},
			expected: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			b, err := (&SPNEGOToken{Init: true, NegTokenInit: tc.have}).ResponseToken()
			require.NoError(t, err)

			var resp NegTokenResp

			require.NoError(t, resp.Unmarshal(b))
			assert.Equal(t, asn1.Enumerated(NegStateAcceptCompleted), resp.NegState)
			assert.True(t, resp.SupportedMech.Equal(gssapi.OIDKRB5.OID()))
			assert.Equal(t, tc.expected, len(resp.ResponseToken) > 0, "an AP-REP must be sent exactly when the AP-REQ asked for one")
		})
	}
}

func TestResponseTokenRefusesAnUnanswerableToken(t *testing.T) {
	t.Parallel()

	undecrypted, _ := verifiedAPREQ(t, mutualSessionKey(0x13))
	undecrypted.APReq.Ticket.DecryptedEncPart.Key = types.EncryptionKey{}

	testCases := []struct {
		name     string
		have     *SPNEGOToken
		expected string
	}{
		{name: "NotAnInitiatorsToken", have: &SPNEGOToken{Resp: true}, expected: "initiator"},
		{name: "WithoutAMechToken", have: &SPNEGOToken{Init: true}, expected: "mech token"},
		{name: "UndecryptedTicket", have: &SPNEGOToken{Init: true, NegTokenInit: NegTokenInit{mechToken: undecrypted}}, expected: "session key"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := tc.have.ResponseToken()
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.expected)
		})
	}
}

func TestMutualRoundTrip(t *testing.T) {
	t.Parallel()

	key := mutualSessionKey(0x88)
	mt, auth := verifiedAPREQ(t, key)

	reply, err := (&SPNEGOToken{Init: true, NegTokenInit: NegTokenInit{mechToken: mt}}).ResponseToken()
	require.NoError(t, err)

	init := initiator(key, mt)
	assert.Equal(t, key, init.sessionKey)
	assert.Equal(t, auth.CTime, init.sentCTime, "the initiator did not remember the ctime it sent")
	assert.Equal(t, auth.Cusec, init.sentCusec)

	assert.NoError(t, init.VerifyMutual(reply))
}

func TestVerifyMutualRefusesAReplyToAnotherExchange(t *testing.T) {
	t.Parallel()

	key := mutualSessionKey(0x99)
	mt, auth := verifiedAPREQ(t, key)

	reply, err := (&SPNEGOToken{Init: true, NegTokenInit: NegTokenInit{mechToken: mt}}).ResponseToken()
	require.NoError(t, err)

	testCases := []struct {
		name     string
		key      types.EncryptionKey
		ctime    time.Time
		cusec    int
		expected string
	}{
		{name: "AnotherCTime", key: key, ctime: auth.CTime.Add(-time.Minute), cusec: auth.Cusec, expected: "another one"},
		{name: "AnotherCusec", key: key, ctime: auth.CTime, cusec: auth.Cusec + 1, expected: "another one"},
		{name: "AnotherSessionKey", key: mutualSessionKey(0xbb), ctime: auth.CTime, cusec: auth.Cusec, expected: "session key"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			other := auth
			other.CTime = tc.ctime
			other.Cusec = tc.cusec

			err := initiatorOf(tc.key, other).VerifyMutual(reply)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.expected)
		})
	}
}

// RFC 4121 Section 4.2.1.
func TestTheMessagesAfterAMechListMICContinueFromItsSequenceNumber(t *testing.T) {
	t.Parallel()

	key := mutualSessionKey(0x64)
	mt, auth := verifiedAPREQ(t, key)

	payload, err := mechListMICPayload(nil, initiatorMechTypes())
	require.NoError(t, err)

	testCases := []struct {
		name     string
		have     int64
		opts     []gssapi.SecurityLayerOption
		expected uint64
	}{
		{name: "InTheMiddle", have: 4242, expected: 4243},
		{name: "AtTheEndOf32Bits", have: math.MaxUint32, expected: 1 << 32},
		{name: "AtTheEndOf32BitsAsSigned", have: -1, expected: 1 << 32},
		{name: "AtTheEndOfAllNumbers", have: math.MaxUint32, opts: []gssapi.SecurityLayerOption{gssapi.SequenceNumbersOf32Bits()}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rep, err := subkeyAPRep(key, auth, types.EncryptionKey{}, tc.have)
			require.NoError(t, err)

			mic, err := newSequencedMechListMIC(payload, key, true, false, seqNum(tc.have))
			require.NoError(t, err)

			s := initiator(key, mt)
			require.NoError(t, s.VerifyMutual(negTokenRespBytes(t, NegTokenResp{
				NegState:      asn1.Enumerated(NegStateAcceptCompleted),
				ResponseToken: rep,
				MechListMIC:   mic,
			})))

			session, err := s.NewSecurityLayerSession(gssapi.SecurityLayerConfidentiality, 0, tc.opts...)
			require.NoError(t, err)

			token, err := acceptorSession(t, gssapi.SecurityLayerConfidentiality, key, false, tc.expected, seqNum(auth.SeqNumber)).Wrap([]byte("message"))
			require.NoError(t, err)

			actual, err := session.Unwrap(token)
			require.NoError(t, err)
			assert.Equal(t, "message", string(actual))
		})
	}
}

// RFC 4178 Section 5.
func TestVerifyMutualRefusesAnEmptyMechListMIC(t *testing.T) {
	t.Parallel()

	key := mutualSessionKey(0x65)
	mt, auth := verifiedAPREQ(t, key)

	rep, err := subkeyAPRep(key, auth, types.EncryptionKey{}, 4242)
	require.NoError(t, err)

	// Marshal leaves an empty checksum out.
	b, err := asn1tools.Marshal(struct {
		NegState      asn1.Enumerated `asn1:"explicit,tag:0"`
		ResponseToken []byte          `asn1:"explicit,tag:2"`
		MechListMIC   []byte          `asn1:"explicit,tag:3"`
	}{NegState: asn1.Enumerated(NegStateAcceptCompleted), ResponseToken: rep, MechListMIC: []byte{}})
	require.NoError(t, err)

	b, err = asn1tools.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: b})
	require.NoError(t, err)

	s := initiator(key, mt)
	require.ErrorContains(t, s.VerifyMutual(b), "mechListMIC")
	assert.False(t, s.acceptorReplied)
}

// RFC 4178 Section 5.
func TestVerifyMutualVerifiesTheMechListMIC(t *testing.T) {
	t.Parallel()

	const seq = 4242

	key, subkey := mutualSessionKey(0x61), mutualSessionKey(0x62)
	mt, auth := verifiedAPREQ(t, key)

	payload, err := mechListMICPayload(nil, initiatorMechTypes())
	require.NoError(t, err)

	other, err := mechListMICPayload(nil, append(initiatorMechTypes(), oidNTLMSSP))
	require.NoError(t, err)

	mic := func(payload []byte, key types.EncryptionKey, fromAcceptor, acceptorSubkey bool) []byte {
		b, err := newSequencedMechListMIC(payload, key, fromAcceptor, acceptorSubkey, seq)
		require.NoError(t, err)

		return b
	}

	testCases := []struct {
		name     string
		have     []byte
		subkey   types.EncryptionKey
		seq      uint64
		expected string
	}{
		{name: "Absent", seq: seq},
		{name: "SessionKey", have: mic(payload, key, true, false), seq: seq + 1},
		{name: "AcceptorSubkey", have: mic(payload, subkey, true, true), subkey: subkey, seq: seq + 1},
		{name: "Malformed", have: []byte{0x04, 0x04}, expected: "mechListMIC"},
		{name: "OfAnotherList", have: mic(other, key, true, false), expected: "does not verify"},
		{name: "OfAnotherKey", have: mic(payload, mutualSessionKey(0x63), true, false), expected: "does not verify"},
		{name: "OfTheInitiator", have: mic(payload, key, false, false), expected: "mechListMIC"},
		{name: "NotWithTheAcceptorSubkey", have: mic(payload, key, true, false), subkey: subkey, expected: "subkey"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rep, err := subkeyAPRep(key, auth, tc.subkey, seq)
			require.NoError(t, err)

			s := initiator(key, mt)
			err = s.VerifyMutual(negTokenRespBytes(t, NegTokenResp{
				NegState:      asn1.Enumerated(NegStateAcceptCompleted),
				SupportedMech: gssapi.OIDKRB5.OID(),
				ResponseToken: rep,
				MechListMIC:   tc.have,
			}))

			if tc.expected != "" {
				require.ErrorContains(t, err, tc.expected)
				assert.False(t, s.acceptorReplied)
				assert.Empty(t, s.acceptorSubkey.KeyValue)

				return
			}

			require.NoError(t, err)
			assert.True(t, s.acceptorReplied)
			assert.Equal(t, tc.seq, s.acceptorSeqNum)
		})
	}
}

func TestVerifyMutualRefusesWithoutAnInitiatedContext(t *testing.T) {
	t.Parallel()

	err := SPNEGOClient(&client.Client{}, "HTTP/host.test.gokrb5").VerifyMutual([]byte{0})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "never initiated")
}

func TestMutualRequestedReadsTheAPREQ(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		option   bool
		flagged  bool
		expected bool
	}{
		{"TheAPOptionAlone", true, false, true},
		{"TheChecksumFlagAlone", false, true, true},
		{"BothAsAnInitiatorSendsThem", true, true, true},
		{"NeitherIsNotARequest", false, false, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.expected, mutualRequested(mutualAPREQ(t, tc.option, tc.flagged)))
		})
	}
}

func TestNewAPReqKeepsThePlaintextAuthenticatorOffTheWire(t *testing.T) {
	t.Parallel()

	key := mutualSessionKey(0xdd)
	mt, _ := verifiedAPREQ(t, key)

	require.False(t, mt.APReq.Authenticator.CTime.IsZero())

	b, err := mt.APReq.Marshal()
	require.NoError(t, err)

	var wire messages.APReq

	require.NoError(t, wire.Unmarshal(b))
	assert.True(t, wire.Authenticator.CTime.IsZero(), "the plaintext authenticator reached the wire")
	assert.NotEmpty(t, wire.EncryptedAuthenticator.Cipher, "the encrypted authenticator did not")
}

func TestNewNegTokenInitKRB5KeepsTheMechToken(t *testing.T) {
	t.Parallel()

	creds := credentials.New("hftsai", athenaRealm)
	creds.SetCName(types.PrincipalName{NameType: nametype.KRB_NT_PRINCIPAL, NameString: testPrincipalName})

	cl := client.Client{Credentials: creds}

	var tkt messages.Ticket

	b, err := hex.DecodeString(fixture.ASN1(t, "ticket"))
	require.NoError(t, err)
	require.NoError(t, tkt.Unmarshal(b))

	n, err := NewNegTokenInitKRB5(&cl, tkt, mutualSessionKey(0xee))
	require.NoError(t, err)
	require.NotEmpty(t, n.MechTokenBytes)

	mt, ok := n.mechToken.(*KRB5Token)
	require.True(t, ok, "the built KRB5 token was dropped, leaving only its bytes")
	assert.False(t, mt.APReq.Authenticator.CTime.IsZero())
}

func TestVerifyMutualRefusesAReplyWithoutAValidAPRep(t *testing.T) {
	t.Parallel()

	key := mutualSessionKey(0x12)
	mt, auth := verifiedAPREQ(t, key)

	apRep, err := mt.APRepToken()
	require.NoError(t, err)

	notAReply := KRB5Token{OID: mt.OID, APReq: mt.APReq}
	notAReply.tokID, _ = hex.DecodeString(TOK_ID_KRB_AP_REQ)

	apReqBytes, err := notAReply.Marshal()
	require.NoError(t, err)

	ed, err := crypto.GetEncryptedData([]byte("this is not an EncAPRepPart"), key, keyusage.AP_REP_ENCPART, 0)
	require.NoError(t, err)

	rubbish := KRB5Token{
		OID:   mt.OID,
		APRep: messages.APRep{PVNO: iana.PVNO, MsgType: msgtype.KRB_AP_REP, EncPart: ed},
	}
	rubbish.tokID, _ = hex.DecodeString(TOK_ID_KRB_AP_REP)

	rubbishBytes, err := rubbish.Marshal()
	require.NoError(t, err)

	wrap := func(t *testing.T, inner []byte) []byte {
		t.Helper()

		return negTokenRespBytes(t, NegTokenResp{
			NegState:      asn1.Enumerated(NegStateAcceptCompleted),
			SupportedMech: gssapi.OIDKRB5.OID(),
			ResponseToken: inner,
		})
	}

	testCases := []struct {
		name     string
		have     []byte
		expected string
	}{
		{name: "NotANegTokenResp", have: []byte{0x30, 0x00, 0xff}, expected: "NegTokenResp"},
		{name: "WithoutAResponseToken", have: wrap(t, nil), expected: "no AP-REP"},
		{name: "Rejected", have: negTokenRespBytes(t, NegTokenResp{NegState: asn1.Enumerated(NegStateReject)}), expected: "rejected"},
		{name: "ResponseTokenThatIsNotAKRB5Token", have: wrap(t, []byte("garbage")), expected: "KRB5 token"},
		{name: "KRB5TokenThatIsAnAPREQ", have: wrap(t, apReqBytes), expected: "not an AP-REP"},
		{name: "APRepWithACorruptCiphertext", have: wrap(t, corruptCipher(t, apRep)), expected: "session key"},
		{name: "APRepThatDecryptsToRubbish", have: wrap(t, rubbishBytes), expected: "malformed"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := initiatorOf(key, auth).VerifyMutual(tc.have)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.expected)
		})
	}
}

func TestMutualAuthenticationOptionDecidesTheAPRep(t *testing.T) {
	t.Parallel()

	asked := acceptedToken(t, "mutual-asked", MutualAuthentication())
	assert.Equal(t, asn1.Enumerated(NegStateAcceptCompleted), asked.NegState)
	assert.NotEmpty(t, asked.ResponseToken, "MutualAuthentication() was given and no AP_REP came back")

	silent := acceptedToken(t, "mutual-silent")
	assert.Equal(t, asn1.Enumerated(NegStateAcceptCompleted), silent.NegState,
		"an initiator that did not ask must still complete the negotiation")
	assert.Empty(t, silent.ResponseToken, "an initiator that did not ask was answered anyway")
}

func mutualSessionKey(fill byte) types.EncryptionKey {
	v := make([]byte, 32)
	for i := range v {
		v[i] = fill
	}

	return types.EncryptionKey{KeyType: 18, KeyValue: v}
}

func verifiedAPREQ(t *testing.T, key types.EncryptionKey, contextFlags ...int) (*KRB5Token, types.Authenticator) {
	t.Helper()

	if len(contextFlags) == 0 {
		contextFlags = []int{gssapi.ContextFlagInteg, gssapi.ContextFlagMutual}
	}

	creds := credentials.New("hftsai", athenaRealm)
	creds.SetCName(types.PrincipalName{NameType: nametype.KRB_NT_PRINCIPAL, NameString: testPrincipalName})

	cl := client.Client{Credentials: creds}

	var tkt messages.Ticket

	b, err := hex.DecodeString(fixture.ASN1(t, "ticket"))
	require.NoError(t, err)
	require.NoError(t, tkt.Unmarshal(b))

	mt, err := NewKRB5TokenAPREQ(&cl, tkt, key, contextFlags, []int{})
	require.NoError(t, err)

	auth := mt.APReq.Authenticator
	require.False(t, auth.CTime.IsZero(), "NewAPReq must keep the plaintext authenticator; the initiator has no other way to remember what it sent")

	auth.CTime = auth.CTime.Add(123456 * time.Nanosecond)
	mt.APReq.Authenticator = auth
	mt.APReq.Ticket.DecryptedEncPart.Key = key

	return &mt, auth
}

func initiator(key types.EncryptionKey, mt *KRB5Token) *SPNEGO {
	s := SPNEGOClient(&client.Client{}, "HTTP/host.test.gokrb5")
	s.rememberExchange(key, NegTokenInit{mechToken: mt})

	return s
}

func initiatorOf(key types.EncryptionKey, auth types.Authenticator) *SPNEGO {
	mt := &KRB5Token{}
	mt.APReq.Authenticator = auth

	return initiator(key, mt)
}

func acceptedToken(t *testing.T, cname string, opts ...KRB5TokenOption) NegTokenResp {
	t.Helper()

	kt := testKeytab(t)
	sname := types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "HTTP/host.test.gokrb5")
	now := time.Now().UTC()

	tkt, key, err := messages.NewTicket(types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, cname), "TEST.GOKRB5",
		sname, "TEST.GOKRB5", types.NewKrbFlags(), kt, etypeID.AES256_CTS_HMAC_SHA1_96, 1,
		now, now, now.Add(time.Hour), now.Add(2*time.Hour))
	require.NoError(t, err)

	creds := credentials.New(cname, "TEST.GOKRB5")
	creds.SetCName(types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, cname))

	n, err := NewNegTokenInitKRB5(&client.Client{Credentials: creds}, tkt, key, opts...)
	require.NoError(t, err)

	b, err := (&SPNEGOToken{Init: true, NegTokenInit: n}).Marshal()
	require.NoError(t, err)

	var st SPNEGOToken

	require.NoError(t, st.Unmarshal(b))

	ok, _, status := SPNEGOService(kt).AcceptSecContext(&st)
	require.True(t, ok, "status was %d: %s", status.Code, status.Message)

	reply, err := st.ResponseToken()
	require.NoError(t, err)

	var resp NegTokenResp

	require.NoError(t, resp.Unmarshal(reply))

	return resp
}

func corruptCipher(t *testing.T, apRep []byte) []byte {
	t.Helper()

	var rep KRB5Token

	require.NoError(t, rep.Unmarshal(apRep))
	require.NotEmpty(t, rep.APRep.EncPart.Cipher)

	rep.APRep.EncPart.Cipher[len(rep.APRep.EncPart.Cipher)-1] ^= 0xff

	b, err := rep.Marshal()
	require.NoError(t, err)

	return b
}

func mutualAPREQ(t *testing.T, option, flagged bool) *KRB5Token {
	t.Helper()

	contextFlags := []int{gssapi.ContextFlagInteg}
	if flagged {
		contextFlags = append(contextFlags, gssapi.ContextFlagMutual)
	}

	mt, _ := verifiedAPREQ(t, mutualSessionKey(0x31), contextFlags...)

	mt.APReq.APOptions = types.NewKrbFlags()
	if option {
		types.SetFlag(&mt.APReq.APOptions, flags.APOptionMutualRequired)
	}

	return mt
}
