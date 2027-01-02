// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/asn1tools"
	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/iana/errorcode"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/iana/flags"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/iana/patype"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
)

// RFC 6113 Sections 5.4.2, 5.4.4 and 5.4.6.
func TestFASTLogin(t *testing.T) {
	t.Parallel()

	cookie := types.PAData{PADataType: patype.PA_FX_COOKIE, PADataValue: []byte("cookie")}

	kdc := newASKDC(t, func(n int, req messages.ASReq) []byte {
		x := openFAST(t, req)

		if n == 1 {
			return x.refuse(t, errorcode.KDC_ERR_PREAUTH_REQUIRED, append(saltPAData(t, kdcSalt), cookie))
		}

		return x.grant(t, nil)
	})
	cl := fastClient(t, kdc.addr)

	require.NoError(t, cl.Login())
	require.NoError(t, cl.Login())

	reqs := kdc.seen()
	require.Len(t, reqs, 3)

	armor := make([][]byte, 0, len(reqs))

	for i, req := range reqs {
		assert.Len(t, req.PAData, 1, "only PA-FX-FAST is outside")

		x := openFAST(t, req)
		assert.Equal(t, req.ReqBody, x.inner.ReqBody)
		assert.Equal(t, 1, countPAData(x.inner.PAData, patype.PA_REQ_ENC_PA_REP))
		assert.Zero(t, countPAData(x.inner.PAData, patype.PA_ENC_TIMESTAMP))
		assert.Equal(t, i == 1, x.inner.PAData.Contains(patype.PA_FX_COOKIE))
		assert.Equal(t, i > 0, x.inner.PAData.Contains(patype.PA_ENCRYPTED_CHALLENGE))

		if i > 0 {
			key := combine(t, x.armor, saltedKey(t), "clientchallengearmor", "challengelongterm")

			var ed types.EncryptedData

			require.NoError(t, ed.Unmarshal(paValue(x.inner.PAData, patype.PA_ENCRYPTED_CHALLENGE)))

			_, err := crypto.DecryptEncPart(ed, key, keyusage.KEY_USAGE_ENC_CHALLENGE_CLIENT)
			assert.NoError(t, err)
		}

		armor = append(armor, x.armor.KeyValue)
	}

	assert.Equal(t, armor[0], armor[1], "a conversation has one armor key")
	assert.NotEqual(t, armor[1], armor[2], "each conversation has its own")
}

// RFC 6113 Sections 5.4.3, 5.4.5 and 5.4.6.
func TestFASTLoginChecksTheReply(t *testing.T) {
	t.Parallel()

	other := types.EncryptionKey{KeyType: etypeID.AES256_CTS_HMAC_SHA1_96, KeyValue: make([]byte, 32)}

	testCases := []struct {
		name     string
		have     func(g *grant)
		lenient  bool
		expected string
		err      error
	}{
		{name: "Valid", have: func(*grant) {}},
		{name: "ValidWithALenientClient", have: func(*grant) {}, lenient: true},
		{name: "NoFAST", have: func(g *grant) { g.plain = true }, err: messages.ErrNoFAST},
		{name: "OtherArmorKey", have: func(g *grant) { g.armor = other }, expected: "error decrypting the FAST response"},
		{name: "OtherNonce", have: func(g *grant) { g.nonce++ }, expected: "nonce in the FAST response"},
		{name: "OtherTicket", have: func(g *grant) { g.swapTicket = true }, expected: "checksum of the ticket"},
		{name: "NoFinished", have: func(g *grant) { g.unfinished = true }, expected: "checksum of the ticket"},
		{name: "OtherNameOutside", have: func(g *grant) { g.outerName = "mallory" }},
		{name: "OtherNameInside", have: func(g *grant) { g.innerName = "mallory" }, expected: "CName in response does not match"},
		{name: "PADataOutside", have: func(g *grant) { g.outerPAData = saltPAData(t, bogusSalt) }},
		{name: "NoChallenge", have: func(g *grant) { g.challenge = "" }, expected: "did not return an encrypted challenge"},
		{name: "ChallengeOfTheClient", have: func(g *grant) { g.reflect = true }, expected: "error decrypting the encrypted challenge"},
		{name: "ChallengeOfTheClientWithALenientClient", have: func(g *grant) { g.reflect = true }, lenient: true, expected: "error decrypting the encrypted challenge"},
		{name: "ChallengeWithThePepperOfTheClient", have: func(g *grant) { g.challenge = "clientchallengearmor" }, expected: "error decrypting the encrypted challenge"},
		{name: "Unstrengthened", have: func(g *grant) { g.strengthen = types.EncryptionKey{} }, err: messages.ErrUnstrengthenedKey},
		{name: "Heimdal7", have: func(g *grant) {
			g.strengthen, g.challenge = types.EncryptionKey{}, "clientchallengearmor"
		}, lenient: true},
		{name: "OtherRequest", have: func(g *grant) { g.altered = true }, expected: "the request may have been altered"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			kdc := newASKDC(t, func(n int, req messages.ASReq) []byte {
				if n == 1 {
					return openFAST(t, req).refuse(t, errorcode.KDC_ERR_PREAUTH_REQUIRED, saltPAData(t, kdcSalt))
				}

				return openFAST(t, req).grant(t, tc.have)
			})

			err := fastClient(t, kdc.addr, AcceptNonconformingFAST(tc.lenient)).Login()

			switch {
			case tc.err != nil:
				assert.ErrorIs(t, err, tc.err)
			case tc.expected != "":
				assert.ErrorContains(t, err, tc.expected)
			default:
				assert.NoError(t, err)
			}
		})
	}
}

// RFC 6113 Section 5.4.4.
func TestFASTLoginOnlyActsOnProtectedErrors(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name string
		have func(x *fastExchange) []byte
		err  error
		text string
	}{
		{name: "PreauthenticationRequired", have: func(*fastExchange) []byte { return preAuthRequiredReply(t, kdcSalt) }, err: messages.ErrNoFAST, text: "KDC_ERR_PREAUTH_REQUIRED"},
		{name: "FASTIsOnlyOffered", have: func(*fastExchange) []byte {
			return krbErrorReply(t, errorcode.KDC_ERR_PREAUTH_REQUIRED, append(saltPAData(t, kdcSalt), types.PAData{PADataType: patype.PA_FX_FAST}))
		}, err: messages.ErrNoFAST, text: "KDC_ERR_PREAUTH_REQUIRED"},
		{name: "OtherRealm", have: func(*fastExchange) []byte { return krbErrorReply(t, errorcode.KDC_ERR_WRONG_REALM, nil) }, err: messages.ErrNoFAST, text: "KDC_ERR_WRONG_REALM"},
		{name: "ProtectedError", have: func(x *fastExchange) []byte { return x.refuse(t, errorcode.KDC_ERR_CLIENT_REVOKED, nil) }, text: "KDC_ERR_CLIENT_REVOKED"},
		{name: "OtherErrorOutside", have: func(x *fastExchange) []byte {
			var e messages.KRBError

			require.NoError(t, e.Unmarshal(x.refuse(t, errorcode.KDC_ERR_CLIENT_REVOKED, nil)))

			e.ErrorCode = errorcode.KDC_ERR_PREAUTH_REQUIRED

			b, err := e.Marshal()
			require.NoError(t, err)

			return b
		}, text: "KDC_ERR_CLIENT_REVOKED"},
		{name: "ErrorForAnotherRequest", have: func(x *fastExchange) []byte {
			x.inner.ReqBody.Nonce++

			return x.refuse(t, errorcode.KDC_ERR_CLIENT_REVOKED, nil)
		}, text: "nonce in the FAST response"},
		{name: "NoErrorInside", have: func(x *fastExchange) []byte {
			return krbErrorReply(t, errorcode.KDC_ERR_CLIENT_REVOKED, types.PADataSequence{x.respond(t, messages.KrbFastResponse{Nonce: x.inner.ReqBody.Nonce})})
		}, text: "PA-FX-ERROR"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			kdc := newASKDC(t, func(_ int, req messages.ASReq) []byte { return tc.have(openFAST(t, req)) })

			err := fastClient(t, kdc.addr).Login()
			require.ErrorContains(t, err, tc.text)
			assert.Len(t, kdc.seen(), 1)

			if tc.err != nil {
				assert.ErrorIs(t, err, tc.err)
			}
		})
	}
}

// RFC 6113 Section 5.4.1.1.
func TestFASTLoginNeedsATicketOfTheHost(t *testing.T) {
	t.Parallel()

	kdc := newASKDC(t, func(int, messages.ASReq) []byte {
		return krbErrorReply(t, errorcode.KDC_ERR_C_PRINCIPAL_UNKNOWN, nil)
	})

	host := asClient(t, kdc.addr)
	err := NewWithPassword(asUser, asRealm, asPass, host.Config, FASTArmor(host)).Login()

	assert.ErrorContains(t, err, "the host has no ticket for "+asRealm)
	assert.Len(t, kdc.seen(), 1, "the client sends nothing without armor")
}

func TestFASTSettingsAreInTheDiagnostics(t *testing.T) {
	t.Parallel()

	actual, err := NewSettings(FASTArmor(&Client{})).JSON()
	require.NoError(t, err)
	assert.Contains(t, actual, `"FASTArmor": true`)
}

func fastClient(t *testing.T, kdcAddr string, settings ...func(*Settings)) *Client {
	t.Helper()

	host := asClient(t, kdcAddr)
	now := time.Now().UTC()

	tgt := messages.Ticket{
		TktVNO: 5, Realm: asRealm, SName: krbtgt(asRealm),
		EncPart: types.EncryptedData{EType: etypeID.AES256_CTS_HMAC_SHA1_96, Cipher: []byte("the ticket of the host")},
	}
	require.NoError(t, host.addHomeSession(asRealm, tgt, messages.EncKDCRepPart{
		Key: hostSessionKey(), AuthTime: now.Add(-time.Minute), EndTime: now.Add(time.Hour),
	}, 0))

	cl := NewWithPassword(asUser, asRealm, asPass, host.Config, append(settings, FASTArmor(host))...)
	t.Cleanup(cl.Destroy)

	return cl
}

func hostSessionKey() types.EncryptionKey {
	return types.EncryptionKey{KeyType: etypeID.AES128_CTS_HMAC_SHA1_96, KeyValue: []byte("0123456789abcdef")}
}

type fastExchange struct {
	outer messages.ASReq
	inner messages.KrbFastReq
	armor types.EncryptionKey

	// The subkey of a TGS request, which its reply is encrypted with.
	subkey types.EncryptionKey
}

func openFAST(t *testing.T, req messages.ASReq) *fastExchange {
	t.Helper()

	var (
		armored messages.KrbFastArmoredReq
		ap      messages.APReq
	)

	x := &fastExchange{outer: req}

	require.NoError(t, armored.Unmarshal(paValue(req.PAData, patype.PA_FX_FAST)))
	require.Equal(t, int32(1), armored.Armor.ArmorType)
	require.NoError(t, ap.Unmarshal(armored.Armor.ArmorValue))
	require.NoError(t, ap.DecryptAuthenticator(hostSessionKey()))
	require.NotEmpty(t, ap.Authenticator.SubKey.KeyValue)

	x.armor = combine(t, ap.Authenticator.SubKey, hostSessionKey(), "subkeyarmor", "ticketarmor")

	b, err := req.ReqBody.Marshal()
	require.NoError(t, err)

	et, err := crypto.GetChecksumEType(armored.ReqChecksum.CksumType)
	require.NoError(t, err)
	require.Equal(t, x.armor.KeyType, et.GetETypeID())
	require.True(t, et.VerifyChecksum(x.armor.KeyValue, b, armored.ReqChecksum.Checksum, keyusage.KEY_USAGE_FAST_REQ_CHKSUM))

	b, err = crypto.DecryptEncPart(armored.EncFastReq, x.armor, keyusage.KEY_USAGE_FAST_ENC)
	require.NoError(t, err)
	require.NoError(t, x.inner.Unmarshal(b))

	return x
}

func (x *fastExchange) respond(t *testing.T, resp messages.KrbFastResponse) types.PAData {
	t.Helper()

	b, err := resp.Marshal()
	require.NoError(t, err)

	ed, err := crypto.GetEncryptedData(b, x.armor, keyusage.KEY_USAGE_FAST_REP, 0)
	require.NoError(t, err)

	rep := messages.KrbFastArmoredRep{EncFastRep: ed}

	b, err = rep.Marshal()
	require.NoError(t, err)

	return types.PAData{PADataType: patype.PA_FX_FAST, PADataValue: b}
}

func (x *fastExchange) refuse(t *testing.T, code int32, pas types.PADataSequence) []byte {
	t.Helper()

	pas = append(pas, types.PAData{PADataType: patype.PA_FX_ERROR, PADataValue: krbErrorReply(t, code, nil)})

	return krbErrorReply(t, code, types.PADataSequence{x.respond(t, messages.KrbFastResponse{PAData: pas, Nonce: x.inner.ReqBody.Nonce})})
}

type grant struct {
	armor                                  types.EncryptionKey
	strengthen                             types.EncryptionKey
	nonce                                  int
	innerName, outerName                   string
	challenge                              string
	outerPAData                            types.PADataSequence
	plain, unfinished, swapTicket, altered bool
	reflect                                bool

	// The key of the client, from PKINIT or SPAKE if it isn't the password.
	longTerm types.EncryptionKey
	pkinit   *types.PAData
}

func (x *fastExchange) grant(t *testing.T, edit func(*grant)) []byte {
	t.Helper()

	strengthen, err := types.GenerateEncryptionKey(crypto.Aes256CtsHmacSha96{})
	require.NoError(t, err)

	g := grant{armor: x.armor, strengthen: strengthen, nonce: x.inner.ReqBody.Nonce, innerName: asUser, outerName: asUser, challenge: "kdcchallengearmor"}
	if edit != nil {
		edit(&g)
	}

	x.armor = g.armor

	longTerm := g.longTerm
	if len(longTerm.KeyValue) == 0 {
		longTerm = saltedKey(t)
	}

	var rep messages.ASRep

	require.NoError(t, rep.Unmarshal(asRepReply(t, x.outer, kdcSalt)))

	pas := rep.PAData
	if g.pkinit != nil {
		pas = types.PADataSequence{*g.pkinit}
	}

	if g.challenge != "" {
		ts, err := types.GetPAEncTSEncAsnMarshalled()
		require.NoError(t, err)

		ed, err := crypto.GetEncryptedData(ts, combine(t, x.armor, longTerm, g.challenge, "challengelongterm"), keyusage.KEY_USAGE_ENC_CHALLENGE_KDC, 0)
		require.NoError(t, err)

		b, err := ed.Marshal()
		require.NoError(t, err)

		if g.reflect {
			b = paValue(x.inner.PAData, patype.PA_ENCRYPTED_CHALLENGE)
		}

		pas = append(pas, types.PAData{PADataType: patype.PA_ENCRYPTED_CHALLENGE, PADataValue: b})
	}

	replyKey := longTerm
	if len(g.strengthen.KeyValue) > 0 {
		replyKey = combine(t, g.strengthen, longTerm, "strengthenkey", "replykey")
	}

	rep.EncPart = x.seal(t, &rep, saltedKey(t), replyKey, g.altered)

	resp := messages.KrbFastResponse{PAData: pas, StrengthenKey: g.strengthen, Nonce: g.nonce}

	if !g.unfinished {
		resp.Finished = x.finish(t, rep.Ticket, g.innerName)
	}

	if g.swapTicket {
		rep.Ticket.EncPart.Cipher = []byte("another ticket")
	}

	rep.CName = types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, g.outerName)
	rep.PAData = append(types.PADataSequence(nil), g.outerPAData...)

	if !g.plain {
		rep.PAData = append(rep.PAData, x.respond(t, resp))
	}

	b, err := rep.Marshal()
	require.NoError(t, err)

	return b
}

func (x *fastExchange) seal(t *testing.T, rep *messages.ASRep, longTerm, replyKey types.EncryptionKey, altered bool) types.EncryptedData {
	t.Helper()

	var enc messages.EncKDCRepPart

	b, err := crypto.DecryptEncPart(rep.EncPart, longTerm, keyusage.AS_REP_ENCPART)
	require.NoError(t, err)
	require.NoError(t, enc.Unmarshal(b))

	// The checksum of RFC 6806 Section 11 is over the whole request, with the key of the reply.
	sent := x.outer
	if altered {
		sent.ReqBody.Nonce++
	}

	b, err = sent.Marshal()
	require.NoError(t, err)

	et, err := crypto.GetEType(replyKey.KeyType)
	require.NoError(t, err)

	cs, err := et.GetChecksumHash(replyKey.KeyValue, b, keyusage.KEY_USAGE_AS_REQ)
	require.NoError(t, err)

	b, err = asn1tools.Marshal(types.PAReqEncPARep{ChksumType: et.GetHashID(), Chksum: cs})
	require.NoError(t, err)

	types.SetFlag(&enc.Flags, flags.EncPARep)
	enc.EncPAData = types.PADataSequence{{PADataType: patype.PA_REQ_ENC_PA_REP, PADataValue: b}}

	b, err = enc.Marshal()
	require.NoError(t, err)

	ed, err := crypto.GetEncryptedData(b, replyKey, keyusage.AS_REP_ENCPART, 0)
	require.NoError(t, err)

	return ed
}

func (x *fastExchange) finish(t *testing.T, tkt messages.Ticket, cname string) messages.KrbFastFinished {
	t.Helper()

	b, err := tkt.Marshal()
	require.NoError(t, err)

	et, err := crypto.GetEType(x.armor.KeyType)
	require.NoError(t, err)

	cs, err := et.GetChecksumHash(x.armor.KeyValue, b, keyusage.KEY_USAGE_FAST_FINISHED)
	require.NoError(t, err)

	return messages.KrbFastFinished{
		Timestamp: time.Now().UTC(), CRealm: asRealm, CName: types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, cname),
		TicketChecksum: types.Checksum{CksumType: et.GetHashID(), Checksum: cs},
	}
}

func combine(t *testing.T, k1, k2 types.EncryptionKey, pepper1, pepper2 string) types.EncryptionKey {
	t.Helper()

	key, err := crypto.CombineKeys(k1, k2, pepper1, pepper2)
	require.NoError(t, err)

	return key
}

func paValue(pas types.PADataSequence, paType int32) []byte {
	for _, pa := range pas {
		if pa.PADataType == paType {
			return pa.PADataValue
		}
	}

	return nil
}
