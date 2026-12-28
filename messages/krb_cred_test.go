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

	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/iana"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/iana/msgtype"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/test/testdata"
	"github.com/go-krb5/krb5/types"
)

func TestUnmarshalKRBCred(t *testing.T) {
	t.Parallel()

	tt := testdataTime(t)

	info := KrbCredInfo{
		Key:       types.EncryptionKey{KeyType: 1, KeyValue: []byte("12345678")},
		PRealm:    testdata.TEST_REALM,
		PName:     testdataPrincipalName(),
		Flags:     asn1.BitString{Bytes: []byte{0xfe, 0xdc, 0xba, 0x98}, BitLength: 32},
		AuthTime:  tt,
		StartTime: tt,
		EndTime:   tt,
		RenewTill: tt,
		SRealm:    testdata.TEST_REALM,
		SName:     testdataPrincipalName(),
		CAddr:     types.HostAddresses{testdataHostAddress(), testdataHostAddress()},
	}

	testCases := []struct {
		name     string
		have     string
		message  unmarshaler
		expected unmarshaler
	}{
		{
			name:    "KRBCred",
			have:    testdata.MarshaledKRB5cred,
			message: &KRBCred{},
			expected: &KRBCred{
				PVNO:    iana.PVNO,
				MsgType: msgtype.KRB_CRED,
				Tickets: []Ticket{testdataTicket(), testdataTicket()},
				EncPart: testdataEncryptedData(),
			},
		},
		{
			name:    "EncKrbCredPart",
			have:    testdata.MarshaledKRB5enc_cred_part,
			message: &EncKrbCredPart{},
			expected: &EncKrbCredPart{
				TicketInfo: []KrbCredInfo{info, info},
				Nonce:      testdata.TEST_NONCE,
				Timestamp:  tt,
				Usec:       123456,
				SAddress:   testdataHostAddress(),
				RAddress:   testdataHostAddress(),
			},
		},
		{
			name:    "EncKrbCredPartOptionalsNULL",
			have:    testdata.MarshaledKRB5enc_cred_partOptionalsNULL,
			message: &EncKrbCredPart{},
			expected: &EncKrbCredPart{
				TicketInfo: []KrbCredInfo{{Key: info.Key}, info},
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

func TestEncKrbCredPartMarshalsSRealmAsAGeneralString(t *testing.T) {
	t.Parallel()

	info := testKrbCredInfo()
	info.SRealm = utf8Realm

	b, err := (&EncKrbCredPart{TicketInfo: []KrbCredInfo{info}}).Marshal()
	require.NoError(t, err)

	expected := append([]byte{0xa8, byte(len(utf8Realm) + 2), 0x1b, byte(len(utf8Realm))}, utf8Realm...)
	assert.True(t, bytes.Contains(b, expected), "srealm is not an explicitly tagged GeneralString of its octets")

	var back EncKrbCredPart

	require.NoError(t, back.Unmarshal(b))
	require.Len(t, back.TicketInfo, 1)
	assert.Equal(t, utf8Realm, back.TicketInfo[0].SRealm)
}

func TestEncKrbCredPartAcceptsAnIA5SRealm(t *testing.T) {
	t.Parallel()

	info := testKrbCredInfo()

	b, err := (&EncKrbCredPart{TicketInfo: []KrbCredInfo{info}}).Marshal()
	require.NoError(t, err)

	general := append([]byte{0xa8, byte(len(info.SRealm) + 2), 0x1b, byte(len(info.SRealm))}, info.SRealm...) //nolint:gosec
	ia5 := append([]byte{0xa8, byte(len(info.SRealm) + 2), 0x16, byte(len(info.SRealm))}, info.SRealm...)     //nolint:gosec

	legacy := bytes.Replace(b, general, ia5, 1)
	require.NotEqual(t, b, legacy, "the encoding has no GeneralString srealm to replace")

	var back EncKrbCredPart

	require.NoError(t, back.Unmarshal(legacy))
	require.Len(t, back.TicketInfo, 1)
	assert.Equal(t, info.SRealm, back.TicketInfo[0].SRealm)
}

func TestKRBCredShouldRoundTrip(t *testing.T) {
	t.Parallel()

	key := testCredKey()
	info := testKrbCredInfo()
	tkt := Ticket{TktVNO: iana.PVNO, Realm: info.SRealm, SName: info.SName}

	cred, err := NewKRBCred([]Ticket{tkt}, []KrbCredInfo{info}, key)
	require.NoError(t, err)

	assert.Equal(t, msgtype.KRB_CRED, cred.MsgType)
	assert.Equal(t, iana.PVNO, cred.PVNO)

	b, err := cred.Marshal()
	require.NoError(t, err)

	var out KRBCred

	require.NoError(t, out.Unmarshal(b))
	require.NoError(t, out.DecryptEncPart(key))

	require.Len(t, out.DecryptedEncPart.TicketInfo, 1)
	actual := out.DecryptedEncPart.TicketInfo[0]
	assert.Equal(t, info.PRealm, actual.PRealm)
	assert.Equal(t, info.PName, actual.PName)
	assert.Equal(t, info.SRealm, actual.SRealm)
	assert.Equal(t, info.SName, actual.SName)
	assert.Equal(t, info.Key, actual.Key)
	assert.True(t, info.EndTime.Equal(actual.EndTime))
}

// TestKRBCredEncPartShouldUseKeyUsage14 asserts RFC 4120 Section 5.8.1: the enc-part is "encrypted under the
// session key shared by the sender and the intended recipient, with a key usage value of 14". A different usage
// would still round trip through our own code and fail against every other implementation.
func TestKRBCredEncPartShouldUseKeyUsage14(t *testing.T) {
	t.Parallel()

	key := testCredKey()
	info := testKrbCredInfo()
	tkt := Ticket{TktVNO: iana.PVNO, Realm: info.SRealm, SName: info.SName}

	cred, err := NewKRBCred([]Ticket{tkt}, []KrbCredInfo{info}, key)
	require.NoError(t, err)

	_, err = crypto.DecryptEncPart(cred.EncPart, key, keyusage.KRB_CRED_ENCPART)
	require.NoError(t, err)

	_, err = crypto.DecryptEncPart(cred.EncPart, key, keyusage.KRB_PRIV_ENCPART)
	require.Error(t, err, "decrypting under the wrong usage must fail, proving the usage is not incidental")
}

// TestEncKrbCredPartShouldOmitTheOptionalFields asserts nonce, timestamp, usec, s-address and r-address are absent
// when unset. They are OPTIONAL in RFC 4120 Section 5.8.1, and MIT clears KRB5_AUTH_CONTEXT_DO_TIME on both sides
// of the GSS forwarding path, so emitting a timestamp buys no freshness check any peer performs while risking a
// clock skew rejection.
func TestEncKrbCredPartShouldOmitTheOptionalFields(t *testing.T) {
	t.Parallel()

	p := &EncKrbCredPart{TicketInfo: []KrbCredInfo{testKrbCredInfo()}}

	b, err := p.Marshal()
	require.NoError(t, err)

	var out EncKrbCredPart

	require.NoError(t, out.Unmarshal(b))
	assert.Zero(t, out.Nonce)
	assert.True(t, out.Timestamp.IsZero())
	assert.Zero(t, out.Usec)
	assert.Empty(t, out.SAddress.Address)
	assert.Empty(t, out.RAddress.Address)
}

// TestKRBCredDecryptEncPartShouldAcceptAnUnencryptedEncPart covers the RFC 4120 Section 5.8.1 implementation note:
// "Implementations of certain applications, most notably certain implementations of the Kerberos GSS-API
// mechanism, do not separately encrypt the contents of the EncKrbCredPart". No confidentiality is lost because the
// whole message travels inside the already encrypted authenticator. We accept this and never emit it.
func TestKRBCredDecryptEncPartShouldAcceptAnUnencryptedEncPart(t *testing.T) {
	t.Parallel()

	info := testKrbCredInfo()

	plain, err := (&EncKrbCredPart{TicketInfo: []KrbCredInfo{info}}).Marshal()
	require.NoError(t, err)

	cred := KRBCred{EncPart: types.EncryptedData{EType: 0, Cipher: plain}}

	require.NoError(t, cred.DecryptEncPart(testCredKey()))
	require.Len(t, cred.DecryptedEncPart.TicketInfo, 1)
	assert.Equal(t, info.PName, cred.DecryptedEncPart.TicketInfo[0].PName)
}

func TestKRBCredDecryptEncPartShouldRejectAShortCipher(t *testing.T) {
	t.Parallel()

	for _, etype := range []int32{17, 18, 19, 20} {
		cred := KRBCred{EncPart: types.EncryptedData{EType: etype, Cipher: []byte{1, 2, 3, 4, 5, 6}}}

		assert.NotPanics(t, func() {
			err := cred.DecryptEncPart(testCredKey())

			require.Error(t, err)
			assert.Contains(t, err.Error(), "too short")
		}, "etype %d must reject a six byte cipher with an error, not a panic", etype)
	}
}

// TestNewKrbCredInfoShouldCopyTheTicketFields asserts the KrbCredInfo mirrors the TGS_REP, as RFC 4120 Section
// 5.8.1 requires: "These fields contain the values of the corresponding fields from the ticket found in the ticket
// field."
func TestNewKrbCredInfoShouldCopyTheTicketFields(t *testing.T) {
	t.Parallel()

	cname := types.PrincipalName{NameType: nametype.KRB_NT_PRINCIPAL, NameString: []string{"testuser1"}}
	dep := EncKDCRepPart{
		Key:      types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{0x0D}, 32)},
		Flags:    asn1.BitString{Bytes: []byte{0x40, 0x00, 0x00, 0x00}, BitLength: 32},
		AuthTime: time.Date(2026, 8, 9, 10, 0, 0, 0, time.UTC),
		EndTime:  time.Date(2026, 8, 9, 20, 0, 0, 0, time.UTC),
		SRealm:   "TEST.GOKRB5",
		SName:    types.PrincipalName{NameType: nametype.KRB_NT_SRV_INST, NameString: []string{"krbtgt", "TEST.GOKRB5"}},
	}

	info := NewKrbCredInfo(dep, cname, "TEST.GOKRB5")

	assert.Equal(t, dep.Key, info.Key)
	assert.Equal(t, dep.Flags, info.Flags)
	assert.Equal(t, dep.SRealm, info.SRealm)
	assert.Equal(t, dep.SName, info.SName)
	assert.Equal(t, cname, info.PName)
	assert.Equal(t, "TEST.GOKRB5", info.PRealm)
	assert.True(t, dep.EndTime.Equal(info.EndTime))
}

func TestKRBCredCCacheShouldPairTicketsWithTheirInfo(t *testing.T) {
	t.Parallel()

	info := testKrbCredInfo()
	tkt := Ticket{
		TktVNO: iana.PVNO,
		Realm:  info.SRealm,
		SName:  info.SName,
	}

	cred, err := NewKRBCred([]Ticket{tkt}, []KrbCredInfo{info}, testCredKey())
	require.NoError(t, err)

	cc, err := cred.CCache()
	require.NoError(t, err)

	assert.Equal(t, uint8(4), cc.Version)
	assert.Equal(t, info.PName, cc.GetClientPrincipalName())
	assert.Equal(t, info.PRealm, cc.GetClientRealm())

	require.Len(t, cc.Credentials, 1)
	actual := cc.Credentials[0]
	assert.Equal(t, info.Key, actual.Key)
	assert.Equal(t, info.SName, actual.Server.PrincipalName)
	assert.Equal(t, info.SRealm, actual.Server.Realm)
	assert.True(t, info.EndTime.Equal(actual.EndTime))
	assert.NotEmpty(t, actual.Ticket, "the marshalled ticket must be carried so the cache is usable")
}

// TestKRBCredCCacheShouldRejectUnpairedTickets asserts the pairing RFC 4120 Section 5.8.1 requires is checked
// rather than assumed. A KRB_CRED from a peer can carry any counts at all.
func TestKRBCredCCacheShouldRejectUnpairedTickets(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		have     KRBCred
		expected string
	}{
		{
			name: "MismatchedCount",
			have: KRBCred{
				Tickets:          []Ticket{{Realm: "TEST.GOKRB5"}, {Realm: "TEST.GOKRB5"}},
				DecryptedEncPart: EncKrbCredPart{TicketInfo: []KrbCredInfo{testKrbCredInfo()}},
			},
			expected: "they must correspond",
		},
		{name: "EmptyCredential", expected: "no credentials"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cc, err := tc.have.CCache()

			require.ErrorContains(t, err, tc.expected)
			assert.Nil(t, cc)
		})
	}
}

func testCredKey() types.EncryptionKey {
	return types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{0x0B}, 32)}
}

func testKrbCredInfo() KrbCredInfo {
	return KrbCredInfo{
		Key:      types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{0x0C}, 32)},
		PRealm:   "TEST.GOKRB5",
		PName:    types.PrincipalName{NameType: nametype.KRB_NT_PRINCIPAL, NameString: []string{"testuser1"}},
		SRealm:   "TEST.GOKRB5",
		SName:    types.PrincipalName{NameType: nametype.KRB_NT_SRV_INST, NameString: []string{"krbtgt", "TEST.GOKRB5"}},
		EndTime:  time.Date(2026, 8, 9, 12, 0, 0, 0, time.UTC),
		AuthTime: time.Date(2026, 8, 9, 10, 0, 0, 0, time.UTC),
	}
}
