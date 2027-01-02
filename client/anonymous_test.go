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
	"github.com/go-krb5/krb5/credentials"
	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/iana/errorcode"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/iana/flags"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/iana/patype"
	"github.com/go-krb5/krb5/internal/cms"
	"github.com/go-krb5/krb5/internal/pkinit/pkinittest"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
)

// RFC 8062 Sections 4.1 and 4.1.1.
func TestAnonymousLogin(t *testing.T) {
	t.Parallel()

	ca := pkinittest.NewAuthority(t, "ca", nil)
	kdc := newASKDC(t, func(n int, req messages.ASReq) []byte {
		if n%2 == 1 {
			return krbErrorReply(t, errorcode.KDC_ERR_PREAUTH_REQUIRED, types.PADataSequence{token(1)})
		}

		return anonymousGrant(t, ca, req, anonymousReply{})
	})

	cl := anonymousClient(t, kdc.addr, ca)
	require.NoError(t, cl.Login())
	require.NoError(t, cl.AffirmLogin())

	reqs := kdc.seen()
	require.Len(t, reqs, 2)

	for _, req := range reqs {
		assert.Equal(t, types.AnonymousPrincipalName(), req.ReqBody.CName)
		assert.Equal(t, asRealm, req.ReqBody.Realm)
		assert.True(t, types.IsFlagSet(&req.ReqBody.KDCOptions, flags.RequestAnonymous))
	}

	signed := openPKINIT(t, reqs[1]).Signed
	assert.Empty(t, signed.Certificates)

	_, err := signed.Verify(true)
	require.ErrorIs(t, err, cms.ErrUnsigned)

	name, realm := cl.Principal()
	assert.Equal(t, types.AnonymousPrincipalName(), name)
	assert.Equal(t, types.AnonymousRealm, realm)

	// The ticket is for the armor of requests to the realm of the KDC.
	tgt, _, err := cl.sessionTGT(asRealm)
	require.NoError(t, err)
	assert.Equal(t, asRealm, tgt.Realm)
	assert.Len(t, kdc.seen(), 2)

	armored := asClient(t, kdc.addr)
	FASTArmor(cl)(armored.settings)

	armor, err := armored.fastArmor(asRealm)
	require.NoError(t, err)
	assert.NotNil(t, armor)
}

// RFC 8062 Section 4.1.
func TestNewFromCCacheOfAnAnonymousClient(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		have     [][2]string
		cname    types.PrincipalName
		crealm   string
		expected string
		err      string
	}{
		{name: "AnonymousRealm", cname: types.AnonymousPrincipalName(), crealm: types.AnonymousRealm, have: [][2]string{{asRealm, asRealm}}, expected: asRealm},
		{name: "AfterAnotherRealm", cname: types.AnonymousPrincipalName(), crealm: types.AnonymousRealm, have: [][2]string{{"OTHER.COM", asRealm}, {asRealm, asRealm}}, expected: asRealm},
		{name: "RealmOfTheKDC", cname: types.AnonymousPrincipalName(), crealm: asRealm, have: [][2]string{{asRealm, asRealm}}, expected: asRealm},
		{name: "OnlyAnotherRealm", cname: types.AnonymousPrincipalName(), crealm: types.AnonymousRealm, have: [][2]string{{"OTHER.COM", asRealm}}, err: "TGT not found"},
		{name: "NoTicket", cname: types.AnonymousPrincipalName(), crealm: types.AnonymousRealm, err: "TGT not found"},
		{name: "OtherNameInTheAnonymousRealm", cname: types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, asUser), crealm: types.AnonymousRealm, have: [][2]string{{asRealm, asRealm}}, err: "TGT not found"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cc := credentials.NewV4CCache()
			cc.SetDefaultPrincipal(credentials.NewPrincipal(tc.cname, tc.crealm))

			now := time.Now().UTC().Truncate(time.Second)

			for _, r := range tc.have {
				sname := types.PrincipalName{NameType: nametype.KRB_NT_SRV_INST, NameString: []string{"krbtgt", r[0]}}

				b, err := (&messages.Ticket{TktVNO: 5, Realm: r[1], SName: sname, EncPart: types.EncryptedData{EType: etypeID.AES256_CTS_HMAC_SHA1_96, Cipher: []byte{1}}}).Marshal()
				require.NoError(t, err)

				cc.AddCredential(&credentials.Credential{
					Client: credentials.NewPrincipal(tc.cname, tc.crealm), Server: credentials.NewPrincipal(sname, r[1]), Key: types.EncryptionKey{KeyType: etypeID.AES256_CTS_HMAC_SHA1_96, KeyValue: make([]byte, 32)},
					AuthTime: now, StartTime: now, EndTime: now.Add(time.Hour), RenewTill: now.Add(time.Hour), TicketFlags: types.NewKrbFlags(), Ticket: b,
				})
			}

			cl, err := NewFromCCache(cc, asClient(t, "127.0.0.1:1").Config)
			if tc.err != "" {
				require.ErrorContains(t, err, tc.err)

				return
			}

			require.NoError(t, err)
			require.NoError(t, cl.Login())
			require.NoError(t, cl.AffirmLogin())

			name, realm := cl.Principal()
			assert.Equal(t, types.AnonymousPrincipalName(), name)
			assert.Equal(t, tc.crealm, realm)

			tgt, _, err := cl.sessionTGT(tc.expected)
			require.NoError(t, err)
			assert.Equal(t, tc.expected, tgt.Realm)

			armored := asClient(t, "127.0.0.1:1")
			FASTArmor(cl)(armored.settings)

			armor, err := armored.fastArmor(tc.expected)
			require.NoError(t, err)
			assert.NotNil(t, armor)
		})
	}
}

// RFC 8062 Sections 4.1.1, 7 and 8.
func TestAnonymousLoginChecksTheReply(t *testing.T) {
	t.Parallel()

	ca := pkinittest.NewAuthority(t, "ca", nil)
	other := pkinittest.NewAuthority(t, "other", nil)

	testCases := []struct {
		name     string
		have     anonymousReply
		settings []func(*Settings)
		expected string
		err      error
	}{
		{name: "Valid"},
		{name: "OldKeyDerivation", have: anonymousReply{pkinit: func(r *pkinittest.Reply) { r.KDF = nil }}},
		{name: "Unsigned", have: anonymousReply{pkinit: func(r *pkinittest.Reply) { r.Signer = nil }}, err: cms.ErrUnsigned},
		{name: "UntrustedKDC", have: anonymousReply{pkinit: func(r *pkinittest.Reply) { r.Signer = other.KDC(t, asRealm) }}, err: ErrUntrustedKDC},
		{name: "NoContribution", have: anonymousReply{rep: func(rep *messages.ASRep, _ *messages.EncKDCRepPart) { rep.PAData = rep.PAData[:1] }}, expected: "did not prove"},
		{name: "MalformedContribution", have: anonymousReply{rep: func(rep *messages.ASRep, _ *messages.EncKDCRepPart) { rep.PAData[1].PADataValue = []byte{1} }}, expected: "error reading the contribution"},
		{name: "ContributionWithAnotherUsage", have: anonymousReply{usage: keyusage.AS_REP_ENCPART}, expected: "error decrypting the contribution"},
		{name: "OtherSessionKey", have: anonymousReply{rep: func(_ *messages.ASRep, enc *messages.EncKDCRepPart) { enc.Key.KeyValue[0] ^= 1 }}, expected: "the session key is not from this key exchange"},
		{name: "OtherRealm", have: anonymousReply{rep: func(rep *messages.ASRep, _ *messages.EncKDCRepPart) { rep.CRealm = asRealm }}, expected: "not for the anonymous client"},
		{name: "OtherName", have: anonymousReply{rep: func(rep *messages.ASRep, _ *messages.EncKDCRepPart) {
			rep.CName = types.PrincipalName{NameType: 1, NameString: []string{asUser}}
		}}, expected: "not for the anonymous client"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			kdc := newASKDC(t, func(_ int, req messages.ASReq) []byte { return anonymousGrant(t, ca, req, tc.have) })
			err := anonymousClient(t, kdc.addr, ca, append(tc.settings, AssumePreAuthentication(true))...).Login()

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

// RFC 8062 Section 7.
func TestPKINITLoginChecksTheSessionKey(t *testing.T) {
	t.Parallel()

	ca := pkinittest.NewAuthority(t, "ca", nil)

	testCases := []struct {
		name     string
		have     anonymousReply
		expected string
	}{
		{name: "Valid"},
		{name: "OtherSessionKey", have: anonymousReply{rep: func(_ *messages.ASRep, enc *messages.EncKDCRepPart) { enc.Key.KeyValue[0] ^= 1 }}, expected: "the session key is not from this key exchange"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			kdc := newASKDC(t, func(_ int, req messages.ASReq) []byte { return anonymousGrant(t, ca, req, tc.have) })

			err := pkinitClient(t, kdc.addr, ca, AssumePreAuthentication(true)).Login()
			if tc.expected != "" {
				assert.ErrorContains(t, err, tc.expected)

				return
			}

			assert.NoError(t, err)
		})
	}
}

// An error that nobody authenticates must not choose the realm of the armor.
func TestAnonymousLoginFollowsNoReferral(t *testing.T) {
	t.Parallel()

	ca := pkinittest.NewAuthority(t, "ca", nil)
	kdc := newASKDC(t, func(int, messages.ASReq) []byte { return krbErrorReply(t, errorcode.KDC_ERR_WRONG_REALM, nil) })

	assert.ErrorContains(t, anonymousClient(t, kdc.addr, ca).Login(), "KDC_ERR_WRONG_REALM")
	assert.Len(t, kdc.seen(), 1)
}

func TestNewAnonymousNeedsAnchors(t *testing.T) {
	t.Parallel()

	_, err := NewAnonymous(asRealm, nil, asClient(t, "").Config)
	assert.ErrorContains(t, err, "no trust anchors")
}

// What the KDC does wrong.
type anonymousReply struct {
	pkinit func(r *pkinittest.Reply)
	usage  uint32
	rep    func(rep *messages.ASRep, enc *messages.EncKDCRepPart)
}

func anonymousClient(t *testing.T, kdcAddr string, ca *pkinittest.Authority, settings ...func(*Settings)) *Client {
	t.Helper()

	cl, err := NewAnonymous(asRealm, ca.Pool(), asClient(t, kdcAddr).Config, settings...)
	require.NoError(t, err)
	t.Cleanup(cl.Destroy)

	return cl
}

func anonymousGrant(t *testing.T, ca *pkinittest.Authority, req messages.ASReq, edit anonymousReply) []byte {
	t.Helper()

	crealm := asRealm
	if req.ReqBody.CName.NameString[0] != asUser {
		crealm = "WELLKNOWN:ANONYMOUS"
	}

	reply := openPKINIT(t, req).Answer(t, ca.KDC(t, asRealm))
	if edit.pkinit != nil {
		edit.pkinit(reply)
	}

	sent, err := req.Marshal()
	require.NoError(t, err)

	value, key := reply.Seal(t, pkinittest.Exchange{
		Realm: asRealm, CRealm: crealm, CName: req.ReqBody.CName.NameString, SName: req.ReqBody.SName.NameString, ASReq: sent, EType: etypeID.AES256_CTS_HMAC_SHA1_96,
	})

	contribution := types.EncryptionKey{KeyType: etypeID.AES128_CTS_HMAC_SHA1_96, KeyValue: []byte("0123456789abcdef")}

	b, err := asn1tools.Marshal(contribution)
	require.NoError(t, err)

	if edit.usage == 0 {
		edit.usage = 44
	}

	ed, err := crypto.GetEncryptedData(b, key, edit.usage, 0)
	require.NoError(t, err)

	kx, err := ed.Marshal()
	require.NoError(t, err)

	session, err := crypto.CombineKeys(contribution, key, "PKINIT", "KEYEXCHANGE")
	require.NoError(t, err)

	pas := types.PADataSequence{{PADataType: patype.PA_PK_AS_REP, PADataValue: value}, {PADataType: patype.PA_PKINIT_KX, PADataValue: kx}}

	return asRepWithKey(t, req, key, pas, func(rep *messages.ASRep, enc *messages.EncKDCRepPart) {
		rep.CRealm, enc.Key = crealm, session

		if edit.rep != nil {
			edit.rep(rep, enc)
		}
	})
}
