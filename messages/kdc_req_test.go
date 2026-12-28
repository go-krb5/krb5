// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package messages

import (
	"bytes"
	"encoding/hex"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/config"
	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/iana"
	"github.com/go-krb5/krb5/iana/addrtype"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/iana/flags"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/iana/msgtype"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/iana/patype"
	"github.com/go-krb5/krb5/internal/fixture"
	"github.com/go-krb5/krb5/types"
)

func TestUnmarshalKDCReq(t *testing.T) {
	t.Parallel()

	tt := testdataTime(t)

	tickets := []Ticket{testdataTicket(), testdataTicket()}

	full := KDCReqBody{
		KDCOptions:        asn1.BitString{Bytes: []byte{0xfe, 0xdc, 0xba, 0x90}, BitLength: 32},
		CName:             testdataPrincipalName(),
		Realm:             athenaRealm,
		SName:             testdataPrincipalName(),
		From:              tt,
		Till:              tt,
		RTime:             tt,
		Nonce:             testNonce,
		EType:             []int32{0, 1},
		Addresses:         types.HostAddresses{testdataHostAddress(), testdataHostAddress()},
		EncAuthData:       testdataEncryptedData(),
		AdditionalTickets: tickets,
	}

	secondTicket := KDCReqBody{
		KDCOptions:        asn1.BitString{Bytes: []byte{0xfe, 0xdc, 0xba, 0x98}, BitLength: 32},
		Realm:             athenaRealm,
		Till:              tt,
		Nonce:             testNonce,
		EType:             []int32{0, 1},
		AdditionalTickets: tickets,
	}

	server := KDCReqBody{
		KDCOptions: asn1.BitString{Bytes: []byte{0xfe, 0xdc, 0xba, 0x90}, BitLength: 32},
		Realm:      athenaRealm,
		SName:      testdataPrincipalName(),
		Till:       tt,
		Nonce:      testNonce,
		EType:      []int32{0, 1},
	}

	testCases := []struct {
		name     string
		have     string
		message  unmarshaler
		expected unmarshaler
	}{
		{
			name:     "KDCReqBody",
			have:     fixture.ASN1(t, "kdc_req_body"),
			message:  &KDCReqBody{},
			expected: &full,
		},
		{
			name:     "KDCReqBodyOptionalsNULLExceptSecondTicket",
			have:     fixture.ASN1(t, "kdc_req_body(optionals NULL except second_ticket)"),
			message:  &KDCReqBody{},
			expected: &secondTicket,
		},
		{
			name:     "KDCReqBodyOptionalsNULLExceptServer",
			have:     fixture.ASN1(t, "kdc_req_body(optionals NULL except server)"),
			message:  &KDCReqBody{},
			expected: &server,
		},
		{
			name:     "ASReq",
			have:     fixture.ASN1(t, "as_req"),
			message:  &ASReq{},
			expected: &ASReq{KDCReqFields{PVNO: iana.PVNO, MsgType: msgtype.KRB_AS_REQ, PAData: testdataPAData(), ReqBody: full}},
		},
		{
			name:     "ASReqOptionalsNULLExceptSecondTicket",
			have:     fixture.ASN1(t, "as_req(optionals NULL except second_ticket)"),
			message:  &ASReq{},
			expected: &ASReq{KDCReqFields{PVNO: iana.PVNO, MsgType: msgtype.KRB_AS_REQ, ReqBody: secondTicket}},
		},
		{
			name:     "ASReqOptionalsNULLExceptServer",
			have:     fixture.ASN1(t, "as_req(optionals NULL except server)"),
			message:  &ASReq{},
			expected: &ASReq{KDCReqFields{PVNO: iana.PVNO, MsgType: msgtype.KRB_AS_REQ, ReqBody: server}},
		},
		{
			name:     "TGSReq",
			have:     fixture.ASN1(t, "tgs_req"),
			message:  &TGSReq{},
			expected: &TGSReq{KDCReqFields{PVNO: iana.PVNO, MsgType: msgtype.KRB_TGS_REQ, PAData: testdataPAData(), ReqBody: full}},
		},
		{
			name:     "TGSReqOptionalsNULLExceptSecondTicket",
			have:     fixture.ASN1(t, "tgs_req(optionals NULL except second_ticket)"),
			message:  &TGSReq{},
			expected: &TGSReq{KDCReqFields{PVNO: iana.PVNO, MsgType: msgtype.KRB_TGS_REQ, ReqBody: secondTicket}},
		},
		{
			name:     "TGSReqOptionalsNULLExceptServer",
			have:     fixture.ASN1(t, "tgs_req(optionals NULL except server)"),
			message:  &TGSReq{},
			expected: &TGSReq{KDCReqFields{PVNO: iana.PVNO, MsgType: msgtype.KRB_TGS_REQ, ReqBody: server}},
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

func TestMarshalKDCReq(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name    string
		have    string
		message marshaler
	}{
		{name: "KDCReqBody", have: fixture.ASN1(t, "kdc_req_body"), message: &KDCReqBody{}},
		{name: "ASReq", have: fixture.ASN1(t, "as_req"), message: &ASReq{}},
		{name: "TGSReq", have: fixture.ASN1(t, "tgs_req"), message: &TGSReq{}},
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

// TestNewForwardedTGSReqShouldRequestAForwardedTGT asserts the KDC options and service name RFC 4120 Section 3.3
// requires of a forwarding request, and mirrors what MIT's krb5_fwd_tgt_creds sends.
func TestNewForwardedTGSReqShouldRequestAForwardedTGT(t *testing.T) {
	t.Parallel()

	c, err := config.NewFromString(fixture.Read(t, "../test/fixtures/gokrb5/krb5.conf"))
	require.NoError(t, err)

	cname := types.PrincipalName{NameType: nametype.KRB_NT_PRINCIPAL, NameString: []string{"testuser1"}}
	key := types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{0x0E}, 32)}

	req, err := NewForwardedTGSReq(cname, "TEST.GOKRB5", "TEST.GOKRB5", c, forwardedTGSReqTestTGT(), key, nil, nil, 0)
	require.NoError(t, err)

	assert.True(t, types.IsFlagSet(&req.ReqBody.KDCOptions, flags.Forwarded), "FORWARDED requests the forwarding")
	assert.True(t, types.IsFlagSet(&req.ReqBody.KDCOptions, flags.Forwardable),
		"RFC 4121 Section 4.1.1: the forwarded ticket SHOULD have its forwardable flag set")
	assert.Equal(t, []string{"krbtgt", "TEST.GOKRB5"}, req.ReqBody.SName.NameString)
	assert.Equal(t, nametype.KRB_NT_SRV_INST, req.ReqBody.SName.NameType)

	decryptForwardedAuthenticator(t, req, key)
}

// TestNewForwardedTGSReqShouldCarryOnlyTheAddressesGiven asserts addresses are the caller's decision. MIT supplies
// them only when the source TGT itself has addresses, and this library defaults NoAddresses to true, so the
// addressless path RFC 4120 Section 2.6 blesses is the normal one.
func TestNewForwardedTGSReqShouldCarryOnlyTheAddressesGiven(t *testing.T) {
	t.Parallel()

	c, err := config.NewFromString(fixture.Read(t, "../test/fixtures/gokrb5/krb5.conf"))
	require.NoError(t, err)

	cname := types.PrincipalName{NameType: nametype.KRB_NT_PRINCIPAL, NameString: []string{"testuser1"}}
	key := types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{0x0E}, 32)}

	none, err := NewForwardedTGSReq(cname, "TEST.GOKRB5", "TEST.GOKRB5", c, forwardedTGSReqTestTGT(), key, nil, nil, 0)
	require.NoError(t, err)
	assert.Empty(t, none.ReqBody.Addresses)
	decryptForwardedAuthenticator(t, none, key)

	addr := types.HostAddress{AddrType: addrtype.IPv4, Address: []byte{10, 0, 0, 9}}

	some, err := NewForwardedTGSReq(cname, "TEST.GOKRB5", "TEST.GOKRB5", c, forwardedTGSReqTestTGT(), key,
		types.HostAddresses{addr}, nil, 0)
	require.NoError(t, err)
	require.Len(t, some.ReqBody.Addresses, 1)
	assert.Equal(t, addr, some.ReqBody.Addresses[0])
	decryptForwardedAuthenticator(t, some, key)
}

// TestNewForwardedTGSReqShouldPinTheEncryptionType asserts the MS-KILE Section 3.3.5.7.4 requirement that the
// client "set the etype field of the TGS-REQ to the contents of the keytype field in the previous TGS-REP". The
// forwarded ticket's session key has to be one the application server can use, and the configured default list
// says nothing about that server.
func TestNewForwardedTGSReqShouldPinTheEncryptionType(t *testing.T) {
	t.Parallel()

	c, err := config.NewFromString(fixture.Read(t, "../test/fixtures/gokrb5/krb5.conf"))
	require.NoError(t, err)

	cname := types.PrincipalName{NameType: nametype.KRB_NT_PRINCIPAL, NameString: []string{"testuser1"}}
	key := types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{0x0E}, 32)}

	pinned, err := NewForwardedTGSReq(cname, "TEST.GOKRB5", "TEST.GOKRB5", c,
		forwardedTGSReqTestTGT(), key, nil, []int32{etypeID.AES128_CTS_HMAC_SHA1_96}, 0)
	require.NoError(t, err)
	assert.Equal(t, []int32{etypeID.AES128_CTS_HMAC_SHA1_96}, pinned.ReqBody.EType)
	decryptForwardedAuthenticator(t, pinned, key)

	unpinned, err := NewForwardedTGSReq(cname, "TEST.GOKRB5", "TEST.GOKRB5", c,
		forwardedTGSReqTestTGT(), key, nil, nil, 0)
	require.NoError(t, err)
	assert.Equal(t, c.LibDefaults.DefaultTGSEnctypeIDs, unpinned.ReqBody.EType)
	assert.NotEqual(t, []int32{etypeID.AES128_CTS_HMAC_SHA1_96}, unpinned.ReqBody.EType)
}

func TestNewForwardedTGSReqShouldAdvertiseSupportedEncryptionTypes(t *testing.T) {
	t.Parallel()

	c, err := config.NewFromString(fixture.Read(t, "../test/fixtures/gokrb5/krb5.conf"))
	require.NoError(t, err)

	cname := types.PrincipalName{NameType: nametype.KRB_NT_PRINCIPAL, NameString: []string{"testuser1"}}
	key := types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{0x0E}, 32)}
	supported := types.NewSupportedETypesFromIDs([]int32{etypeID.AES256_CTS_HMAC_SHA1_96, etypeID.RC4_HMAC})

	req, err := NewForwardedTGSReq(cname, "TEST.GOKRB5", "TEST.GOKRB5", c,
		forwardedTGSReqTestTGT(), key, nil, nil, supported)
	require.NoError(t, err)

	require.True(t, req.PAData.Contains(patype.PA_TGS_REQ), "the authenticating PA-TGS-REQ must survive")
	require.True(t, req.PAData.Contains(patype.PA_SUPPORTED_ETYPES))

	assert.Equal(t, supported, types.SupportedETypesFromPAData(req.PAData))
	decryptForwardedAuthenticator(t, req, key)

	none, err := NewForwardedTGSReq(cname, "TEST.GOKRB5", "TEST.GOKRB5", c,
		forwardedTGSReqTestTGT(), key, nil, nil, 0)
	require.NoError(t, err)
	assert.False(t, none.PAData.Contains(patype.PA_SUPPORTED_ETYPES))
	assert.True(t, none.PAData.Contains(patype.PA_TGS_REQ))
}

func TestNewASReqHonorsTheConfiguredRenewLifetime(t *testing.T) {
	t.Parallel()

	c := config.New()
	c.LibDefaults.RenewLifetime = 72 * time.Hour

	cname := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "testuser")

	before := time.Now().UTC()

	a, err := NewASReqForTGT("TEST.GOKRB5", c, cname)
	require.NoError(t, err)

	assert.True(t, types.IsFlagSet(&a.ReqBody.KDCOptions, flags.Renewable), "the renewable option should be set")

	assert.WithinDuration(t, before.Add(72*time.Hour), a.ReqBody.RTime, 10*time.Second)
}

func TestNewTGSReqRenewingAServiceTicketShouldUseTheTGSREQAuthenticatorKeyUsage(t *testing.T) {
	t.Parallel()

	c, err := config.NewFromString(fixture.Read(t, "../test/fixtures/gokrb5/krb5.conf"))
	require.NoError(t, err)

	cname := types.PrincipalName{NameType: nametype.KRB_NT_PRINCIPAL, NameString: []string{testUser}}
	key := types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{0x0E}, 32)}

	svc := Ticket{
		Realm: testRealm,
		SName: types.PrincipalName{NameType: nametype.KRB_NT_PRINCIPAL, NameString: []string{testHTTPService, testHTTPHost}},
	}

	req, err := NewTGSReq(cname, testRealm, testRealm, c, svc, key, svc.SName, true)
	require.NoError(t, err)

	decryptForwardedAuthenticator(t, req, key)
}

func TestASReqWithUTF8NamesRoundTrips(t *testing.T) {
	t.Parallel()

	cname := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "jurišić")

	req, err := NewASReqForTGT(utf8Realm, config.New(), cname)
	require.NoError(t, err)

	b, err := req.Marshal()
	require.NoError(t, err)

	var back ASReq

	require.NoError(t, back.Unmarshal(b))
	assert.Equal(t, cname, back.ReqBody.CName)
	assert.Equal(t, utf8Realm, back.ReqBody.Realm)
	assert.Equal(t, req.ReqBody.SName, back.ReqBody.SName)
}

func forwardedTGSReqTestTGT() Ticket {
	const realm = "TEST.GOKRB5"

	return Ticket{
		Realm: realm,
		SName: types.PrincipalName{NameType: nametype.KRB_NT_SRV_INST, NameString: []string{"krbtgt", realm}},
	}
}

func decryptForwardedAuthenticator(t *testing.T, req TGSReq, sessionKey types.EncryptionKey) {
	t.Helper()

	var pa *types.PAData

	for i := range req.PAData {
		if req.PAData[i].PADataType == patype.PA_TGS_REQ {
			pa = &req.PAData[i]

			break
		}
	}

	require.NotNil(t, pa, "a TGS-REQ must carry a PA-TGS-REQ entry")

	var apReq APReq
	require.NoError(t, apReq.Unmarshal(pa.PADataValue))

	ab, err := crypto.DecryptEncPart(apReq.EncryptedAuthenticator, sessionKey, keyusage.TGS_REQ_PA_TGS_REQ_AP_REQ_AUTHENTICATOR)
	require.NoError(t, err, "PA-DATA authenticator must decrypt under key usage 7 (TGS_REQ_PA_TGS_REQ_AP_REQ_AUTHENTICATOR)")

	var auth types.Authenticator
	require.NoError(t, auth.Unmarshal(ab))
}
