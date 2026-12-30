// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package messages

import (
	"bytes"
	"encoding/hex"
	"log"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/iana"
	"github.com/go-krb5/krb5/iana/addrtype"
	"github.com/go-krb5/krb5/iana/adtype"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/iana/patype"
	"github.com/go-krb5/krb5/iana/trtype"
	"github.com/go-krb5/krb5/internal/fixture"
	"github.com/go-krb5/krb5/keytab"
	"github.com/go-krb5/krb5/types"
)

func TestUnmarshalTicket(t *testing.T) {
	t.Parallel()

	tt := testdataTime(t)

	testCases := []struct {
		name     string
		have     string
		message  unmarshaler
		expected unmarshaler
	}{
		{
			name:    "Ticket",
			have:    fixture.ASN1(t, "ticket"),
			message: &Ticket{},
			expected: &Ticket{
				TktVNO:  iana.PVNO,
				Realm:   athenaRealm,
				SName:   testdataPrincipalName(),
				EncPart: testdataEncryptedData(),
			},
		},
		{
			name:    "EncTicketPart",
			have:    fixture.ASN1(t, "enc_tkt_part"),
			message: &EncTicketPart{},
			expected: &EncTicketPart{
				Flags:     asn1.BitString{Bytes: []byte{0xfe, 0xdc, 0xba, 0x98}, BitLength: 32},
				Key:       types.EncryptionKey{KeyType: 1, KeyValue: []byte("12345678")},
				CRealm:    athenaRealm,
				CName:     testdataPrincipalName(),
				Transited: TransitedEncoding{TRType: trtype.DOMAIN_X500_COMPRESS, Contents: []byte("EDU,MIT.,ATHENA.,WASHINGTON.EDU,CS.")},
				AuthTime:  tt,
				StartTime: tt,
				EndTime:   tt,
				RenewTill: tt,
				CAddr:     types.HostAddresses{testdataHostAddress(), testdataHostAddress()},
				AuthorizationData: types.AuthorizationData{
					{ADType: adtype.ADIfRelevant, ADData: []byte(testAuthorizationDataValue)},
					{ADType: adtype.ADIfRelevant, ADData: []byte(testAuthorizationDataValue)},
				},
			},
		},
		{
			name:    "EncTicketPartOptionalsNULL",
			have:    fixture.ASN1(t, "enc_tkt_part(optionals NULL)"),
			message: &EncTicketPart{},
			expected: &EncTicketPart{
				Flags:     asn1.BitString{Bytes: []byte{0xfe, 0xdc, 0xba, 0x98}, BitLength: 32},
				Key:       types.EncryptionKey{KeyType: 1, KeyValue: []byte("12345678")},
				CRealm:    athenaRealm,
				CName:     testdataPrincipalName(),
				Transited: TransitedEncoding{TRType: trtype.DOMAIN_X500_COMPRESS, Contents: []byte("EDU,MIT.,ATHENA.,WASHINGTON.EDU,CS.")},
				AuthTime:  tt,
				EndTime:   tt,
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

func TestMarshalTicket(t *testing.T) {
	t.Parallel()

	var a Ticket

	b, err := hex.DecodeString(fixture.ASN1(t, "ticket"))
	require.NoError(t, err)

	require.NoError(t, a.Unmarshal(b))

	mb, err := a.Marshal()
	require.NoError(t, err)

	assert.Equal(t, b, mb)
}

func TestAuthorizationDataGetPACTypeGOKRB5TestData(t *testing.T) {
	t.Parallel()

	b, err := hex.DecodeString(fixture.Read(t, "../test/fixtures/active-directory/authorization_data.hex"))
	require.NoError(t, err)

	var a types.AuthorizationData

	require.NoError(t, a.Unmarshal(b))

	tkt := Ticket{
		Realm: "TEST.GOKRB5",
		EncPart: types.EncryptedData{
			EType: 18,
			KVNO:  2,
		},
		DecryptedEncPart: EncTicketPart{
			CRealm:            "USER.GOKRB5",
			CName:             types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "testuser1"),
			AuthTime:          time.Date(2017, 5, 6, 15, 53, 11, 0, time.UTC),
			AuthorizationData: a,
		},
	}

	b, err = hex.DecodeString(fixture.Read(t, "../test/fixtures/gokrb5/syshttp.keytab.hex"))
	require.NoError(t, err)

	kt := keytab.New()

	require.NoError(t, kt.Unmarshal(b))

	sname := types.PrincipalName{NameType: nametype.KRB_NT_PRINCIPAL, NameString: []string{"sysHTTP"}}
	w := bytes.NewBufferString("")
	l := log.New(w, "", 0)

	isPAC, pac, err := tkt.GetPACType(kt, &sname, l)
	if err != nil {
		require.NoError(t, err)
	}

	assert.True(t, isPAC)
	assert.Equal(t, 5, len(pac.Buffers))
	assert.Equal(t, uint32(5), pac.CBuffers)
	assert.Equal(t, uint32(0), pac.Version)
	assert.NotNil(t, pac.KerbValidationInfo)
	assert.NotNil(t, pac.ClientInfo)
	assert.NotNil(t, pac.UPNDNSInfo)
	assert.NotNil(t, pac.KDCChecksum)
	assert.NotNil(t, pac.ServerChecksum)
}

// MS-PAC Section 2.7.
func TestGetPACTypeShouldCompareTheClientWithTheTicket(t *testing.T) {
	t.Parallel()

	authTime := time.Date(2017, 5, 6, 15, 53, 11, 0, time.UTC)

	testCases := []struct {
		name     string
		cname    string
		authTime time.Time
		expected string
	}{
		{name: "SameClient", cname: "testuser1", authTime: authTime},
		{name: "AnotherClient", cname: "testuser2", authTime: authTime, expected: `the PAC is for the client "testuser1", but the ticket is for "testuser2"`},
		{name: "AnotherCase", cname: "TESTUSER1", authTime: authTime, expected: `the PAC is for the client "testuser1", but the ticket is for "TESTUSER1"`},
		{name: "AnotherLogin", cname: "testuser1", authTime: authTime.Add(time.Second), expected: "the PAC is for the authentication at 2017-05-06T15:53:11Z, but that of the ticket was at 2017-05-06T15:53:12Z"},
	}

	b, err := hex.DecodeString(fixture.Read(t, "../test/fixtures/active-directory/authorization_data.hex"))
	require.NoError(t, err)

	var a types.AuthorizationData

	require.NoError(t, a.Unmarshal(b))

	b, err = hex.DecodeString(fixture.Read(t, "../test/fixtures/gokrb5/syshttp.keytab.hex"))
	require.NoError(t, err)

	kt := keytab.New()
	require.NoError(t, kt.Unmarshal(b))

	sname := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "sysHTTP")

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tkt := Ticket{
				Realm:   "TEST.GOKRB5",
				EncPart: types.EncryptedData{EType: 18, KVNO: 2},
				DecryptedEncPart: EncTicketPart{
					CRealm:            "USER.GOKRB5",
					CName:             types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, tc.cname),
					AuthTime:          tc.authTime,
					AuthorizationData: a,
				},
			}

			isPAC, _, err := tkt.GetPACType(kt, &sname, nil)
			assert.True(t, isPAC)

			if tc.expected == "" {
				assert.NoError(t, err)
			} else {
				assert.EqualError(t, err, tc.expected)
			}
		})
	}
}

func TestGetPACTypeWithoutAPAC(t *testing.T) {
	t.Parallel()

	empty, err := asn1.Marshal(types.AuthorizationData{},
		asn1.WithMarshalSlicePreserveTypes(true), asn1.WithMarshalSliceAllowStrings(true))
	require.NoError(t, err)

	testCases := []struct {
		name   string
		have   []byte
		logger *log.Logger
	}{
		{name: "EmptyIfRelevant", have: empty, logger: log.New(bytes.NewBufferString(""), "", 0)},
		{name: "MalformedIfRelevantWithNilLogger", have: []byte{0xFF, 0xFF, 0xFF}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tkt := Ticket{
				Realm: "TEST.GOKRB5",
				DecryptedEncPart: EncTicketPart{
					AuthorizationData: types.AuthorizationData{
						{ADType: adtype.ADIfRelevant, ADData: tc.have},
					},
				},
			}

			require.NotPanics(t, func() {
				isPAC, _, err := tkt.GetPACType(keytab.New(), nil, tc.logger)

				assert.False(t, isPAC)
				assert.NoError(t, err)
			})
		})
	}
}

func TestGetPACTypePACNotFirstInIfRelevant(t *testing.T) {
	t.Parallel()

	b, err := hex.DecodeString(fixture.Read(t, "../test/fixtures/active-directory/authorization_data.hex"))
	require.NoError(t, err)

	var a types.AuthorizationData

	require.NoError(t, a.Unmarshal(b))
	require.Equal(t, adtype.ADIfRelevant, a[0].ADType)

	var inner types.AuthorizationData

	require.NoError(t, inner.Unmarshal(a[0].ADData))
	require.NotEmpty(t, inner)

	inner = append(types.AuthorizationData{
		{ADType: adtype.ADIntendedForServer, ADData: []byte{0x01, 0x02, 0x03}},
	}, inner...)

	a[0].ADData, err = asn1.Marshal(inner,
		asn1.WithMarshalSlicePreserveTypes(true), asn1.WithMarshalSliceAllowStrings(true))
	require.NoError(t, err)

	tkt := Ticket{
		Realm: "TEST.GOKRB5",
		EncPart: types.EncryptedData{
			EType: 18,
			KVNO:  2,
		},
		DecryptedEncPart: EncTicketPart{
			CRealm:            "USER.GOKRB5",
			CName:             types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "testuser1"),
			AuthTime:          time.Date(2017, 5, 6, 15, 53, 11, 0, time.UTC),
			AuthorizationData: a,
		},
	}

	b, err = hex.DecodeString(fixture.Read(t, "../test/fixtures/gokrb5/syshttp.keytab.hex"))
	require.NoError(t, err)

	kt := keytab.New()

	require.NoError(t, kt.Unmarshal(b))

	sname := types.PrincipalName{NameType: nametype.KRB_NT_PRINCIPAL, NameString: []string{"sysHTTP"}}
	w := bytes.NewBufferString("")

	isPAC, p, err := tkt.GetPACType(kt, &sname, log.New(w, "", 0))

	require.NoError(t, err)
	assert.True(t, isPAC)
	assert.NotNil(t, p.KerbValidationInfo)
	assert.NotNil(t, p.ServerChecksum)
}

func TestTicketWithUTF8NamesRoundTrips(t *testing.T) {
	t.Parallel()

	tkt := testWireTicket()
	tkt.Realm = utf8Realm
	tkt.SName = types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "HTTP/čeština.example")

	b, err := tkt.Marshal()
	require.NoError(t, err)

	var back Ticket

	require.NoError(t, back.Unmarshal(b))
	assert.Equal(t, tkt.Realm, back.Realm)
	assert.Equal(t, tkt.SName, back.SName)
	assert.Equal(t, tkt.EncPart, back.EncPart)
}

// A Ticket's DecryptedEncPart is filled in by Decrypt, never by the peer. RFC 4120 Section 5.3 defines the wire
// Ticket as four fields, so an element appended past them must not reach it: a caller reading DecryptedEncPart is
// entitled to assume the KDC sealed what it finds there.
func TestTicketUnmarshalShouldNotAcceptADecryptedEncPart(t *testing.T) {
	t.Parallel()

	tkt := testWireTicket()

	b, err := tkt.Marshal()
	require.NoError(t, err)

	forged, err := asn1.Marshal(EncTicketPart{
		Flags:     types.NewKrbFlags(),
		Key:       types.EncryptionKey{KeyType: 18, KeyValue: []byte("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")},
		CRealm:    "EVIL.REALM",
		CName:     types.PrincipalName{NameType: nametype.KRB_NT_PRINCIPAL, NameString: []string{"administrator"}},
		Transited: TransitedEncoding{TRType: trtype.DOMAIN_X500_COMPRESS},
		AuthTime:  time.Now().UTC(),
		EndTime:   time.Now().UTC().Add(time.Hour),
	}, asn1.WithMarshalSlicePreserveTypes(true), asn1.WithMarshalSliceAllowStrings(true))
	require.NoError(t, err)

	var actual Ticket

	if err := actual.Unmarshal(appendToSequence(t, b, forged)); err == nil {
		assert.Empty(t, actual.DecryptedEncPart.CName.NameString,
			"a client name appended to the wire ticket became its decrypted part")
		assert.Empty(t, actual.DecryptedEncPart.CRealm)
		assert.Empty(t, actual.DecryptedEncPart.Key.KeyValue,
			"a session key appended to the wire ticket became its decrypted part")
	}
}

func TestTicketMarshalShouldNotEmitTheDecryptedEncPart(t *testing.T) {
	t.Parallel()

	tkt := testWireTicket()

	clean, err := tkt.Marshal()
	require.NoError(t, err)

	sessionKey := []byte("SUPER-SECRET-SESSION-KEY-32BYTES")
	tkt.DecryptedEncPart = EncTicketPart{
		Flags:     types.NewKrbFlags(),
		Key:       types.EncryptionKey{KeyType: 18, KeyValue: sessionKey},
		CRealm:    testRealm,
		CName:     types.PrincipalName{NameType: nametype.KRB_NT_PRINCIPAL, NameString: []string{"testuser"}},
		Transited: TransitedEncoding{TRType: trtype.DOMAIN_X500_COMPRESS},
		AuthTime:  time.Now().UTC(),
		EndTime:   time.Now().UTC().Add(time.Hour),
	}

	decrypted, err := tkt.Marshal()
	require.NoError(t, err)

	assert.NotContains(t, string(decrypted), string(sessionKey),
		"marshaling a decrypted ticket put its session key on the wire")
	assert.Equal(t, clean, decrypted,
		"decrypting a ticket must not change the bytes it marshals to")
}

func appendToSequence(t *testing.T, b, extra []byte) []byte {
	t.Helper()

	lenBytes := func(n int) []byte {
		if n < 128 {
			return []byte{byte(n)}
		}

		var l []byte
		for m := n; m > 0; m >>= 8 {
			l = append([]byte{byte(m & 0xff)}, l...)
		}

		return append([]byte{byte(0x80 | len(l))}, l...)
	}

	hdr := func(p int) int {
		if b[p] < 0x80 {
			return 1
		}

		return 1 + int(b[p]&0x7f)
	}

	p := 1 + hdr(1)
	seqTag := b[p]
	p++
	p += hdr(p)

	inner := append(append([]byte{}, b[p:]...), extra...)
	seq := append([]byte{seqTag}, lenBytes(len(inner))...)
	seq = append(seq, inner...)

	out := append([]byte{b[0]}, lenBytes(len(seq))...)

	return append(out, seq...)
}

func testWireTicket() Ticket {
	return Ticket{
		TktVNO:  iana.PVNO,
		Realm:   testRealm,
		SName:   types.PrincipalName{NameType: nametype.KRB_NT_SRV_INST, NameString: []string{"HTTP", "host.test.gokrb5"}},
		EncPart: types.EncryptedData{EType: 18, KVNO: 1, Cipher: []byte{1, 2, 3, 4}},
	}
}

func testdataTime(t *testing.T) time.Time {
	t.Helper()

	tt, err := time.Parse(testTimeFormat, testTime)
	require.NoError(t, err)

	return tt
}

func testdataTicket() Ticket {
	return Ticket{
		TktVNO:  iana.PVNO,
		Realm:   athenaRealm,
		SName:   testdataPrincipalName(),
		EncPart: testdataEncryptedData(),
	}
}

func testdataPrincipalName() types.PrincipalName {
	return types.PrincipalName{NameType: nametype.KRB_NT_PRINCIPAL, NameString: testPrincipalName}
}

func testdataEncryptedData() types.EncryptedData {
	return types.EncryptedData{EType: testEType, KVNO: iana.PVNO, Cipher: []byte(testCiphertext)}
}

func testdataHostAddress() types.HostAddress {
	return types.HostAddress{AddrType: addrtype.IPv4, Address: []byte{0x12, 0xd0, 0x00, 0x23}}
}

func testdataPAData() types.PADataSequence {
	return types.PADataSequence{
		{PADataType: patype.PA_SAM_RESPONSE, PADataValue: []byte(testPADataValue)},
		{PADataType: patype.PA_SAM_RESPONSE, PADataValue: []byte(testPADataValue)},
	}
}
