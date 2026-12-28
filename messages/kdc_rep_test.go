// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package messages

import (
	"encoding/hex"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/config"
	"github.com/go-krb5/krb5/credentials"
	"github.com/go-krb5/krb5/iana"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/iana/msgtype"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/keytab"
	"github.com/go-krb5/krb5/test/testdata"
	"github.com/go-krb5/krb5/types"
)

func TestUnmarshalKDCRep(t *testing.T) {
	t.Parallel()

	tt := testdataTime(t)

	testCases := []struct {
		name     string
		have     string
		message  unmarshaler
		expected unmarshaler
	}{
		{
			name:    "ASRep",
			have:    testdata.MarshaledKRB5as_rep,
			message: &ASRep{},
			expected: &ASRep{KDCRepFields{
				PVNO:    iana.PVNO,
				MsgType: msgtype.KRB_AS_REP,
				PAData:  testdataPAData(),
				CRealm:  testdata.TEST_REALM,
				CName:   testdataPrincipalName(),
				Ticket:  testdataTicket(),
				EncPart: testdataEncryptedData(),
			}},
		},
		{
			name:    "ASRepOptionalsNULL",
			have:    testdata.MarshaledKRB5as_repOptionalsNULL,
			message: &ASRep{},
			expected: &ASRep{KDCRepFields{
				PVNO:    iana.PVNO,
				MsgType: msgtype.KRB_AS_REP,
				CRealm:  testdata.TEST_REALM,
				CName:   testdataPrincipalName(),
				Ticket:  testdataTicket(),
				EncPart: testdataEncryptedData(),
			}},
		},
		{
			name:    "TGSRep",
			have:    testdata.MarshaledKRB5tgs_rep,
			message: &TGSRep{},
			expected: &TGSRep{KDCRepFields{
				PVNO:    iana.PVNO,
				MsgType: msgtype.KRB_TGS_REP,
				PAData:  testdataPAData(),
				CRealm:  testdata.TEST_REALM,
				CName:   testdataPrincipalName(),
				Ticket:  testdataTicket(),
				EncPart: testdataEncryptedData(),
			}},
		},
		{
			name:    "TGSRepOptionalsNULL",
			have:    testdata.MarshaledKRB5tgs_repOptionalsNULL,
			message: &TGSRep{},
			expected: &TGSRep{KDCRepFields{
				PVNO:    iana.PVNO,
				MsgType: msgtype.KRB_TGS_REP,
				CRealm:  testdata.TEST_REALM,
				CName:   testdataPrincipalName(),
				Ticket:  testdataTicket(),
				EncPart: testdataEncryptedData(),
			}},
		},
		{
			name:    "EncKDCRepPart",
			have:    testdata.MarshaledKRB5enc_kdc_rep_part,
			message: &EncKDCRepPart{},
			expected: &EncKDCRepPart{
				Key:           types.EncryptionKey{KeyType: 1, KeyValue: []byte("12345678")},
				LastReqs:      []LastReq{{LRType: -5, LRValue: tt}, {LRType: -5, LRValue: tt}},
				Nonce:         testdata.TEST_NONCE,
				KeyExpiration: tt,
				Flags:         asn1.BitString{Bytes: []byte{0xfe, 0xdc, 0xba, 0x98}, BitLength: 32},
				AuthTime:      tt,
				StartTime:     tt,
				EndTime:       tt,
				RenewTill:     tt,
				SRealm:        testdata.TEST_REALM,
				SName:         testdataPrincipalName(),
				CAddr:         types.HostAddresses{testdataHostAddress(), testdataHostAddress()},
			},
		},
		{
			name:    "EncKDCRepPartOptionalsNULL",
			have:    testdata.MarshaledKRB5enc_kdc_rep_partOptionalsNULL,
			message: &EncKDCRepPart{},
			expected: &EncKDCRepPart{
				Key:      types.EncryptionKey{KeyType: 1, KeyValue: []byte("12345678")},
				LastReqs: []LastReq{{LRType: -5, LRValue: tt}, {LRType: -5, LRValue: tt}},
				Nonce:    testdata.TEST_NONCE,
				Flags:    asn1.BitString{Bytes: []byte{0xfe, 0x5c, 0xba, 0x98}, BitLength: 32},
				AuthTime: tt,
				EndTime:  tt,
				SRealm:   testdata.TEST_REALM,
				SName:    testdataPrincipalName(),
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			b, err := hex.DecodeString(tc.have)
			require.NoError(t, err)

			require.NoError(t, tc.message.Unmarshal(b))
			assert.Equal(t, tc.expected, tc.message)
		})
	}
}

func TestMarshalKDCRep(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name    string
		have    string
		message marshaler
	}{
		{name: "ASRep", have: testdata.MarshaledKRB5as_rep, message: &ASRep{}},
		{name: "TGSRep", have: testdata.MarshaledKRB5tgs_rep, message: &TGSRep{}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			b, err := hex.DecodeString(tc.have)
			require.NoError(t, err)

			require.NoError(t, tc.message.Unmarshal(b))

			mb, err := tc.message.Marshal()
			require.NoError(t, err)

			assert.Equal(t, b, mb)
		})
	}
}

func TestUnmarshalASRepDecodeAndDecrypt(t *testing.T) {
	t.Parallel()

	ktb, err := hex.DecodeString(testuser1EType18Keytab)
	require.NoError(t, err)

	kt := keytab.New()

	require.NoError(t, kt.Unmarshal(ktb))

	testCases := []struct {
		name string
		have *credentials.Credentials
	}{
		{name: "WithKeytab", have: credentials.New(testUser, testRealm).WithKeytab(kt)},
		{name: "WithPassword", have: credentials.New(testUser, testRealm).WithPassword(testUserPassword)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var asRep ASRep

			b, err := hex.DecodeString(testuser1EType18ASREP)
			require.NoError(t, err)

			require.NoError(t, asRep.Unmarshal(b))

			assert.Equal(t, 5, asRep.PVNO)
			assert.Equal(t, 11, asRep.MsgType)
			assert.Equal(t, testRealm, asRep.CRealm)
			assert.Equal(t, int32(1), asRep.CName.NameType)
			assert.Equal(t, testUser, asRep.CName.NameString[0])
			assert.Equal(t, int32(19), asRep.PAData[0].PADataType)
			assert.Equal(t, 5, asRep.Ticket.TktVNO)
			assert.Equal(t, testRealm, asRep.Ticket.Realm)
			assert.Equal(t, int32(2), asRep.Ticket.SName.NameType)
			assert.Equal(t, "krbtgt", asRep.Ticket.SName.NameString[0])
			assert.Equal(t, testRealm, asRep.Ticket.SName.NameString[1])
			assert.Equal(t, etypeID.AES256_CTS_HMAC_SHA1_96, asRep.Ticket.EncPart.EType)
			assert.Equal(t, 1, asRep.Ticket.EncPart.KVNO)
			assert.Equal(t, etypeID.AES256_CTS_HMAC_SHA1_96, asRep.EncPart.EType)
			assert.Equal(t, 0, asRep.EncPart.KVNO)

			_, err = asRep.DecryptEncPart(tc.have)
			require.NoError(t, err)

			assert.Equal(t, int32(18), asRep.DecryptedEncPart.Key.KeyType)
			assert.IsType(t, time.Time{}, asRep.DecryptedEncPart.LastReqs[0].LRValue)
			assert.Equal(t, 2069991465, asRep.DecryptedEncPart.Nonce)
			assert.IsType(t, time.Time{}, asRep.DecryptedEncPart.KeyExpiration)
			assert.IsType(t, time.Time{}, asRep.DecryptedEncPart.AuthTime)
			assert.IsType(t, time.Time{}, asRep.DecryptedEncPart.StartTime)
			assert.IsType(t, time.Time{}, asRep.DecryptedEncPart.EndTime)
			assert.IsType(t, time.Time{}, asRep.DecryptedEncPart.RenewTill)
			assert.Equal(t, testRealm, asRep.DecryptedEncPart.SRealm)
			assert.Equal(t, nametype.KRB_NT_SRV_INST, asRep.DecryptedEncPart.SName.NameType)
			assert.Equal(t, []string{"krbtgt", testRealm}, asRep.DecryptedEncPart.SName.NameString)
		})
	}
}

func TestTGSRepVerifyChecksTheServiceName(t *testing.T) {
	t.Parallel()

	// RFC 4120 Section 3.3.4: "The server name returned in the reply is the true principal name of the service."
	// RFC 6806 Section 6 forbids the KDC changing it even when canonicalization is requested: "Names MUST NOT be
	// changed in the response to a TGS request." A referral is the one reply that legitimately names something
	// else, and carries a ticket granting ticket for the next hop.
	asked := types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "HTTP/host.test.gokrb5")

	testCases := []struct {
		name    string
		replied types.PrincipalName
		ok      bool
	}{
		{"TheServiceRequested", asked, true},
		{"AReferralToAnotherRealm", types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "krbtgt/OTHER.GOKRB5"), true},
		{"ADifferentService", types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "HTTP/elsewhere.test.gokrb5"), false},
		{"ADifferentServiceOnTheSameHost", types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "ldap/host.test.gokrb5"), false},
		{"NoServiceNameAtAll", types.PrincipalName{NameType: nametype.KRB_NT_SRV_INST}, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			req, rep := tgsExchangeFor(asked, tc.replied)

			ok, err := rep.Verify(config.New(), req)

			assert.Equal(t, tc.ok, ok)

			if tc.ok {
				assert.NoError(t, err)
			} else {
				assert.Error(t, err)
			}
		})
	}
}

func TestTGSRepVerifyChecksTheTicketAgreesWithTheEncryptedPart(t *testing.T) {
	t.Parallel()

	// RFC 6806 Section 6 warns that "the service name in a ticket is not cryptographically protected and can be
	// changed by parties other than the KDC". The name in the encrypted part is the authenticated one, so a
	// reply whose two copies disagree has had the unprotected one altered.
	asked := types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "HTTP/host.test.gokrb5")

	req, rep := tgsExchangeFor(asked, asked)
	rep.Ticket.SName = types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "HTTP/elsewhere.test.gokrb5")

	ok, err := rep.Verify(config.New(), req)

	assert.False(t, ok)
	assert.Error(t, err)
}

func tgsExchangeFor(requested, replied types.PrincipalName) (TGSReq, TGSRep) {
	const realm = "TEST.GOKRB5"

	cname := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "testuser")
	now := time.Now().UTC()

	req := TGSReq{KDCReqFields{
		ReqBody: KDCReqBody{CName: cname, Realm: realm, SName: requested, Nonce: 42},
	}}

	rep := TGSRep{KDCRepFields{
		CName:  cname,
		Ticket: Ticket{Realm: realm, SName: replied},
		DecryptedEncPart: EncKDCRepPart{
			Nonce:     42,
			SRealm:    realm,
			SName:     replied,
			AuthTime:  now,
			StartTime: now,
			EndTime:   now.Add(time.Hour),
		},
	}}

	return req, rep
}
