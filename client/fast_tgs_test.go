// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/config"
	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/iana/errorcode"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/iana/patype"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
)

// RFC 6113 Sections 5.4.2 and 5.4.3.
func TestFASTTicketChecksTheReply(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		have     func(g *tgsGrant)
		realm    string
		expected string
		err      error
	}{
		{name: "Valid", have: func(*tgsGrant) {}},
		{name: "NoFAST", have: func(g *tgsGrant) { g.plain = true }, err: messages.ErrNoFAST},
		{name: "NoFASTNorStrengthenedKey", have: func(g *tgsGrant) { g.plain, g.unstrengthened = true, true }, err: messages.ErrNoFAST},
		{name: "Unstrengthened", have: func(g *tgsGrant) { g.unstrengthened = true }, expected: "no key to strengthen"},
		{name: "OtherNonce", have: func(g *tgsGrant) { g.otherNonce = true }, expected: "nonce in the FAST response"},
		{name: "OtherTicket", have: func(g *tgsGrant) { g.swapTicket = true }, expected: "checksum of the ticket"},
		{name: "SessionKey", have: func(g *tgsGrant) { g.sessionKey = true }, expected: "error decrypting TGS_REP"},
		{name: "OtherRealm", realm: "OTHER.EXAMPLE", have: func(*tgsGrant) {}},
		{name: "OtherRealmWithoutFAST", realm: "OTHER.EXAMPLE", have: func(g *tgsGrant) { g.plain, g.unstrengthened = true, true }},
		{name: "OtherRealmWithFASTRemoved", realm: "OTHER.EXAMPLE", have: func(g *tgsGrant) { g.plain = true }, expected: "error decrypting TGS_REP"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			kdc := newS4UKDC(t, func(_ int, req messages.TGSReq) []byte {
				return openTGS(t, req).grantTicket(t, req.ReqBody.SName, serviceName(), tc.have)
			})
			cl := armoredClient(t, kdc.addr)

			realm := s4uRealm
			if tc.realm != "" {
				realm = tc.realm
			}

			tgt, key, err := cl.sessionTGT(s4uRealm)
			require.NoError(t, err)

			_, rep, err := cl.TGSREQGenerateAndExchange(types.NewServicePrincipalName("HTTP/web.test.gokrb5"), realm, tgt, key, false)

			switch {
			case tc.err != nil:
				assert.ErrorIs(t, err, tc.err)
			case tc.expected != "":
				assert.ErrorContains(t, err, tc.expected)
			default:
				require.NoError(t, err)
				assert.Equal(t, "HTTP/web.test.gokrb5", rep.Ticket.SName.PrincipalNameString())
			}
		})
	}
}

// RFC 6113 Section 5.4.4.
func TestFASTTicketOnlyActsOnProtectedErrors(t *testing.T) {
	t.Parallel()

	plain := func(*fastExchange) []byte { return refusal(t, errorcode.KDC_ERR_ETYPE_NOSUPP, "") }
	protected := func(x *fastExchange) []byte { return x.refuse(t, errorcode.KDC_ERR_ETYPE_NOSUPP, nil) }

	testCases := []struct {
		name     string
		have     func(x *fastExchange) []byte
		realm    string
		err      bool
		requests int
	}{
		{name: "Protected", have: protected, realm: s4uRealm, requests: 2},
		{name: "Unprotected", have: plain, realm: s4uRealm, err: true, requests: 1},
		{name: "UnprotectedFromAnotherRealm", have: plain, realm: "OTHER.EXAMPLE", requests: 2},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			kdc := newS4UKDC(t, func(_ int, req messages.TGSReq) []byte { return tc.have(openTGS(t, req)) })
			cl := armoredClient(t, kdc.addr)

			tgt, key, err := cl.sessionTGT(s4uRealm)
			require.NoError(t, err)

			// A refusal has the client ask again with other encryption types, which a forged one must not.
			for _, etypes := range [][]int32{{s4uSessionKey().KeyType}, nil} {
				_, _, err = cl.forwardedTGSExchange(tc.realm, tgt, key, nil, etypes, types.SupportedETypes(0))
				if !kdcRefused(err) {
					break
				}
			}

			require.ErrorContains(t, err, "KDC_ERR_ETYPE_NOSUPP")
			assert.Equal(t, tc.err, !kdcRefused(err))
			assert.Len(t, kdc.seen(), tc.requests)

			if tc.err {
				assert.ErrorIs(t, err, messages.ErrNoFAST)
			}
		})
	}
}

// MS-SFU Section 2.2.2.
func TestFASTProtectsAnImpersonation(t *testing.T) {
	t.Parallel()

	kdc := newS4UKDC(t, func(_ int, req messages.TGSReq) []byte {
		assert.Len(t, req.PAData, 2, "only PA-TGS-REQ and PA-FX-FAST are outside")

		x := openTGS(t, req)
		assert.True(t, x.inner.PAData.Contains(patype.PA_FOR_USER))

		var have messages.PAS4UX509User

		require.NoError(t, have.Unmarshal(paValue(x.inner.PAData, patype.PA_FOR_X509_USER)))

		b, err := have.UserID.Marshal()
		require.NoError(t, err)

		et, err := crypto.GetEType(x.subkey.KeyType)
		require.NoError(t, err)
		assert.True(t, et.VerifyChecksum(x.subkey.KeyValue, b, have.Cksum.Checksum, keyusage.PA_S4U_X509_USER_REQUEST))

		inner := messages.TGSReq{KDCReqFields: messages.KDCReqFields{PAData: x.inner.PAData, ReqBody: x.inner.ReqBody}}

		return x.grantTicket(t, req.ReqBody.SName, alice(), func(g *tgsGrant) { g.padata = kdcS4UEcho(t, inner, x.subkey, nil) })
	})

	_, _, err := armoredClient(t, kdc.addr).S4U2Self(alice(), s4uRealm)
	require.NoError(t, err)
}

func TestNonconformingFASTLeavesTicketRequestsUnprotected(t *testing.T) {
	t.Parallel()

	kdc := newS4UKDC(t, func(_ int, req messages.TGSReq) []byte {
		assert.False(t, req.PAData.Contains(patype.PA_FX_FAST))

		return reply(t, req, s4uSessionKey(), serviceName(), true)
	})

	_, _, err := armoredClient(t, kdc.addr, AcceptNonconformingFAST(true)).GetServiceTicket("HTTP/web.test.gokrb5")
	require.NoError(t, err)
}

func serviceName() types.PrincipalName {
	return types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, s4uService)
}

func armoredClient(t *testing.T, kdcAddr string, settings ...func(*Settings)) *Client {
	t.Helper()

	cl := s4uClient(t, kdcAddr)
	cl.Config.Realms = append(cl.Config.Realms, config.Realm{Realm: "OTHER.EXAMPLE", KDC: []string{kdcAddr}})
	// The armor is the ticket of the client itself, so the host isn't asked for one.
	cl.settings = NewSettings(append(settings, FASTArmor(&Client{}))...)

	return cl
}

func openTGS(t *testing.T, req messages.TGSReq) *fastExchange {
	t.Helper()

	var (
		armored messages.KrbFastArmoredReq
		ap      messages.APReq
		auth    types.Authenticator
	)

	pa := paValue(req.PAData, patype.PA_TGS_REQ)
	require.NoError(t, ap.Unmarshal(pa))

	b, err := crypto.DecryptEncPart(ap.EncryptedAuthenticator, s4uSessionKey(), keyusage.TGS_REQ_PA_TGS_REQ_AP_REQ_AUTHENTICATOR)
	require.NoError(t, err)
	require.NoError(t, auth.Unmarshal(b))
	require.NotEmpty(t, auth.SubKey.KeyValue)

	x := &fastExchange{subkey: auth.SubKey, armor: combine(t, auth.SubKey, s4uSessionKey(), "subkeyarmor", "ticketarmor")}

	et, err := crypto.GetEType(x.armor.KeyType)
	require.NoError(t, err)

	b, err = req.ReqBody.Marshal()
	require.NoError(t, err)
	require.True(t, et.VerifyChecksum(s4uSessionKey().KeyValue, b, auth.Cksum.Checksum, keyusage.TGS_REQ_PA_TGS_REQ_AP_REQ_AUTHENTICATOR_CHKSUM))

	require.NoError(t, armored.Unmarshal(paValue(req.PAData, patype.PA_FX_FAST)))
	require.Empty(t, armored.Armor.ArmorValue, "the armor is implicit")
	require.True(t, et.VerifyChecksum(x.armor.KeyValue, pa, armored.ReqChecksum.Checksum, keyusage.KEY_USAGE_FAST_REQ_CHKSUM))

	b, err = crypto.DecryptEncPart(armored.EncFastReq, x.armor, keyusage.KEY_USAGE_FAST_ENC)
	require.NoError(t, err)
	require.NoError(t, x.inner.Unmarshal(b))
	require.False(t, x.inner.PAData.Contains(patype.PA_TGS_REQ))

	return x
}

type tgsGrant struct {
	plain, unstrengthened, otherNonce, swapTicket, sessionKey bool
	padata                                                    types.PADataSequence
}

func (x *fastExchange) grantTicket(t *testing.T, sname, cname types.PrincipalName, edit func(*tgsGrant)) []byte {
	t.Helper()

	var g tgsGrant

	edit(&g)

	inner := messages.TGSReq{KDCReqFields: messages.KDCReqFields{PAData: x.inner.PAData, ReqBody: x.inner.ReqBody}}
	rep := tgsRepNaming(t, inner, s4uSessionKey(), cname, sname, true)

	b, err := crypto.DecryptEncPart(rep.EncPart, s4uSessionKey(), keyusage.TGS_REP_ENCPART_SESSION_KEY)
	require.NoError(t, err)

	resp := messages.KrbFastResponse{PAData: g.padata, Nonce: x.inner.ReqBody.Nonce, Finished: x.finish(t, rep.Ticket, cname.PrincipalNameString())}
	resp.Finished.CRealm, resp.Finished.CName = rep.CRealm, cname

	key := x.subkey

	if !g.unstrengthened {
		resp.StrengthenKey, err = types.GenerateEncryptionKey(crypto.Aes256CtsHmacSha96{})
		require.NoError(t, err)

		key = combine(t, resp.StrengthenKey, x.subkey, "strengthenkey", "replykey")
	}

	if !g.sessionKey {
		rep.EncPart, err = crypto.GetEncryptedData(b, key, keyusage.TGS_REP_ENCPART_AUTHENTICATOR_SUB_KEY, 0)
		require.NoError(t, err)
	}

	if g.otherNonce {
		resp.Nonce++
	}

	if g.swapTicket {
		rep.Ticket.EncPart.Cipher = []byte("another ticket")
	}

	if !g.plain {
		rep.PAData = types.PADataSequence{x.respond(t, resp)}
	}

	return marshalTGSRep(t, rep)
}
