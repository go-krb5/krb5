// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package messages

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/config"
	"github.com/go-krb5/krb5/credentials"
	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/iana/asn1apptag"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/iana/flags"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/types"
)

// RFC 4120 Section 5.2.8.
func TestKDCReqBodyShouldReadShortOptionsFromTheStart(t *testing.T) {
	testCases := []struct {
		name     string
		have     asn1.BitString
		expected []byte
	}{
		{"ShouldReadFullLength", asn1.BitString{Bytes: []byte{0x40, 0x81, 0x00, 0x10}, BitLength: 32}, []byte{0x40, 0x81, 0x00, 0x10}},
		{"ShouldAppendMissingOctets", asn1.BitString{Bytes: []byte{0x40, 0x81}, BitLength: 16}, []byte{0x40, 0x81, 0x00, 0x00}},
		{"ShouldAppendAfterPartialOctet", asn1.BitString{Bytes: []byte{0x40}, BitLength: 2}, []byte{0x40, 0x00, 0x00, 0x00}},
		{"ShouldReadEmpty", asn1.BitString{}, []byte{0x00, 0x00, 0x00, 0x00}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			body := KDCReqBody{KDCOptions: tc.have, Realm: "TEST.GOKRB5", Till: time.Unix(1893456000, 0).UTC(), EType: []int32{18}}

			b, err := body.Marshal()
			require.NoError(t, err)

			var actual KDCReqBody

			require.NoError(t, actual.Unmarshal(b))
			assert.Equal(t, tc.expected, actual.KDCOptions.Bytes)
			assert.Equal(t, 32, actual.KDCOptions.BitLength)
		})
	}
}

// RFC 4120 Section 5.4.2.
func TestEncKDCRepPartShouldHaveTheTagOfItsMessage(t *testing.T) {
	part := EncKDCRepPart{Flags: types.NewKrbFlags(), SRealm: "TEST.GOKRB5", AuthTime: time.Unix(1893456000, 0).UTC(), EndTime: time.Unix(1893456000, 0).UTC()}

	testCases := []struct {
		name     string
		have     func() ([]byte, error)
		expected int
	}{
		{"ShouldTagASRep", part.Marshal, asn1apptag.EncASRepPart},
		{"ShouldTagTGSRep", part.MarshalTGSRepPart, asn1apptag.EncTGSRepPart},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			b, err := tc.have()
			require.NoError(t, err)

			var raw asn1.RawValue

			_, err = asn1.Unmarshal(b, &raw)
			require.NoError(t, err)
			assert.Equal(t, asn1.ClassApplication, raw.Class)
			assert.Equal(t, tc.expected, raw.Tag)

			var actual EncKDCRepPart

			require.NoError(t, actual.Unmarshal(b))
			assert.Equal(t, part.SRealm, actual.SRealm)
		})
	}
}

// RFC 4120 Section 5.4.1.
func TestNewTGSReqShouldLeaveTheClientOutOfTheBody(t *testing.T) {
	cname := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "testuser")
	key := types.EncryptionKey{KeyType: etypeID.AES256_CTS_HMAC_SHA1_96, KeyValue: make([]byte, 32)}

	req, err := NewTGSReq(cname, "TEST.GOKRB5", "TEST.GOKRB5", config.New(), Ticket{Realm: "TEST.GOKRB5"}, key,
		types.NewServicePrincipalName("HTTP/host.test.gokrb5"), false)
	require.NoError(t, err)

	assert.Empty(t, req.ReqBody.CName.NameString)

	var ap APReq

	require.NoError(t, ap.Unmarshal(req.PAData[0].PADataValue))

	b, err := crypto.DecryptEncPart(ap.EncryptedAuthenticator, key, keyusage.TGS_REQ_PA_TGS_REQ_AP_REQ_AUTHENTICATOR)
	require.NoError(t, err)

	var auth types.Authenticator

	require.NoError(t, auth.Unmarshal(b))
	assert.Equal(t, cname, auth.CName)
}

// RFC 4120 Section 5.3 for the times, and RFC 4120 Section 3.3.4 for the client.
func TestTGSRepVerifyShouldCompareClocksByTheStartTime(t *testing.T) {
	const skew = 5 * time.Minute

	now := time.Now().UTC()

	testCases := []struct {
		name     string
		auth     time.Time
		start    time.Time
		expected bool
	}{
		{"ShouldAcceptCurrentStartTime", now.Add(-time.Hour), now, true},
		{"ShouldAcceptOldAuthTimeWithoutStartTime", now.Add(-time.Hour), time.Time{}, true},
		{"ShouldRefuseFutureAuthTimeWithoutStartTime", now.Add(time.Hour), time.Time{}, false},
		{"ShouldRefuseOldStartTime", now.Add(-2 * time.Hour), now.Add(-time.Hour), false},
		{"ShouldRefuseFutureStartTime", now.Add(-time.Hour), now.Add(time.Hour), false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sname := types.NewServicePrincipalName("HTTP/host.test.gokrb5")
			req, rep := tgsExchangeFor(sname, sname)
			rep.DecryptedEncPart.AuthTime = tc.auth
			rep.DecryptedEncPart.StartTime = tc.start

			cfg := config.New()
			cfg.LibDefaults.Clockskew = skew

			ok, err := rep.Verify(cfg, req)
			assert.Equal(t, tc.expected, ok)
			assert.Equal(t, tc.expected, err == nil)
		})
	}
}

// RFC 6806 Section 6.
func TestASRepVerifyShouldFollowCanonicalization(t *testing.T) {
	const (
		realm = "TEST.GOKRB5"
		short = "TEST"
	)

	testCases := []struct {
		name         string
		canonicalize bool
		requested    string
		client       string
		crealm       string
		sname        string
		srealm       string
		expected     string
	}{
		{name: "ShouldAcceptSameNames", requested: realm, client: "alias", crealm: realm, sname: "krbtgt/" + realm, srealm: realm},
		{name: "ShouldRefuseClientNotAskedFor", requested: realm, client: "user", crealm: realm, sname: "krbtgt/" + realm, srealm: realm, expected: "CName in response"},
		{name: "ShouldRefuseRealmNotAskedFor", requested: short, client: "alias", crealm: realm, sname: "krbtgt/" + realm, srealm: realm, expected: "CRealm in response"},
		{name: "ShouldAcceptCanonicalClient", canonicalize: true, requested: realm, client: "user", crealm: realm, sname: "krbtgt/" + realm, srealm: realm},
		{name: "ShouldAcceptCanonicalRealm", canonicalize: true, requested: short, client: "user", crealm: realm, sname: "krbtgt/" + realm, srealm: realm},
		{name: "ShouldAcceptCanonicalRealmWithRequestedService", canonicalize: true, requested: short, client: "user", crealm: realm, sname: "krbtgt/" + short, srealm: realm},
		{name: "ShouldRefuseOtherService", canonicalize: true, requested: realm, client: "user", crealm: realm, sname: "HTTP/evil", srealm: realm, expected: "SName in response"},
		{name: "ShouldRefuseTicketGrantingServiceOfOtherRealm", canonicalize: true, requested: realm, client: "user", crealm: realm, sname: "krbtgt/EVIL", srealm: realm, expected: "SName in response"},
		{name: "ShouldRefuseServiceRealmThatIsNotTheClients", canonicalize: true, requested: short, client: "user", crealm: realm, sname: "krbtgt/" + realm, srealm: "EVIL", expected: "SRealm in response"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.New()
			cfg.LibDefaults.Canonicalize = tc.canonicalize
			creds := credentials.New("alias", tc.requested).WithPassword("password")

			req, err := NewASReqForTGT(tc.requested, cfg, creds.CName())
			require.NoError(t, err)
			assert.Equal(t, tc.canonicalize, types.IsFlagSet(&req.ReqBody.KDCOptions, flags.Canonicalize))

			cname := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, tc.client)

			key, _, err := crypto.GetKeyFromPassword("password", cname, tc.crealm, etypeID.AES256_CTS_HMAC_SHA1_96, nil)
			require.NoError(t, err)

			now := time.Now().UTC()
			part := EncKDCRepPart{
				Key: key, Nonce: req.ReqBody.Nonce, Flags: types.NewKrbFlags(), AuthTime: now, EndTime: now.Add(time.Hour),
				SRealm: tc.srealm, SName: types.NewPrincipalName(nametype.KRB_NT_SRV_INST, tc.sname),
			}

			b, err := part.Marshal()
			require.NoError(t, err)

			ed, err := crypto.GetEncryptedData(b, key, keyusage.AS_REP_ENCPART, 1)
			require.NoError(t, err)

			rep := ASRep{KDCRepFields{CName: cname, CRealm: tc.crealm, EncPart: ed}}

			ok, err := rep.Verify(cfg, creds, req)

			if tc.expected != "" {
				assert.False(t, ok)
				assert.ErrorContains(t, err, tc.expected)

				return
			}

			require.NoError(t, err)
			assert.True(t, ok)
		})
	}
}

// RFC 8062 Sections 4.1 and 4.2.
func TestRequestsOfAnAnonymousClientShouldAskForAnonymity(t *testing.T) {
	testCases := []struct {
		name     string
		have     types.PrincipalName
		expected bool
	}{
		{name: "Anonymous", have: types.AnonymousPrincipalName(), expected: true},
		{name: "User", have: types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "testuser")},
		{name: "OtherWellKnownName", have: types.PrincipalName{NameType: nametype.KRB_NT_WELLKNOWN, NameString: []string{"WELLKNOWN", "OTHER"}}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			as, err := NewASReqForTGT("TEST.GOKRB5", config.New(), tc.have)
			require.NoError(t, err)

			key := types.EncryptionKey{KeyType: etypeID.AES256_CTS_HMAC_SHA1_96, KeyValue: make([]byte, 32)}

			tgs, err := NewTGSReq(tc.have, types.AnonymousRealm, "TEST.GOKRB5", config.New(), Ticket{Realm: "TEST.GOKRB5"}, key,
				types.NewServicePrincipalName("HTTP/host.test.gokrb5"), false)
			require.NoError(t, err)

			// The option is bit 16, which is the first of the third octet.
			assert.Equal(t, tc.expected, as.ReqBody.KDCOptions.Bytes[2]&0x80 != 0)
			assert.Equal(t, tc.expected, tgs.ReqBody.KDCOptions.Bytes[2]&0x80 != 0)
		})
	}
}

// RFC 8062 Section 4.3.
func TestASRepVerifyShouldRequireTheAnonymityThatWasAskedFor(t *testing.T) {
	testCases := []struct {
		name     string
		asked    bool
		given    bool
		expected string
	}{
		{name: "Given", asked: true, given: true},
		{name: "NotGiven", asked: true, expected: "not anonymous"},
		{name: "NotAskedFor"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			const realm = "TEST.GOKRB5"

			cfg, creds := config.New(), credentials.New("testuser", realm)

			req, err := NewASReqForTGT(realm, cfg, creds.CName())
			require.NoError(t, err)

			now := time.Now().UTC()
			key := types.EncryptionKey{KeyType: etypeID.AES256_CTS_HMAC_SHA1_96, KeyValue: make([]byte, 32)}
			part := EncKDCRepPart{Key: key, Nonce: req.ReqBody.Nonce, Flags: types.NewKrbFlags(), AuthTime: now, EndTime: now.Add(time.Hour), SRealm: realm, SName: req.ReqBody.SName}

			if tc.asked {
				types.SetFlag(&req.ReqBody.KDCOptions, flags.RequestAnonymous)
			}

			if tc.given {
				types.SetFlag(&part.Flags, flags.Anonymous)
			}

			b, err := part.Marshal()
			require.NoError(t, err)

			ed, err := crypto.GetEncryptedData(b, key, keyusage.AS_REP_ENCPART, 1)
			require.NoError(t, err)

			rep := ASRep{KDCRepFields{CName: creds.CName(), CRealm: realm, EncPart: ed}}
			rep.SetReplyKey(key)

			ok, err := rep.Verify(cfg, creds, req)
			assert.Equal(t, tc.expected == "", ok)

			if tc.expected != "" {
				assert.ErrorContains(t, err, tc.expected)
			}
		})
	}
}

// RFC 4120 Section 5.1.3.
func TestKDCReqShouldLeaveOutEmptySequences(t *testing.T) {
	req, err := NewASReqForTGT("TEST.GOKRB5", config.New(), types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "testuser"))
	require.NoError(t, err)

	b, err := req.Marshal()
	require.NoError(t, err)

	var outer, seq asn1.RawValue

	_, err = asn1.Unmarshal(b, &outer)
	require.NoError(t, err)
	_, err = asn1.Unmarshal(outer.Bytes, &seq)
	require.NoError(t, err)

	var tags []int

	for rest := seq.Bytes; len(rest) > 0; {
		var field asn1.RawValue

		rest, err = asn1.Unmarshal(rest, &field)
		require.NoError(t, err)

		tags = append(tags, field.Tag)
	}

	assert.Equal(t, []int{1, 2, 4}, tags)
}
