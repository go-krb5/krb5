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

	"github.com/go-krb5/krb5/asn1tools"
	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/iana"
	"github.com/go-krb5/krb5/iana/addrtype"
	"github.com/go-krb5/krb5/iana/asn1apptag"
	"github.com/go-krb5/krb5/iana/errorcode"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/iana/msgtype"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/keytab"
	"github.com/go-krb5/krb5/test/testdata"
	"github.com/go-krb5/krb5/types"
)

func TestUnmarshalAPReq(t *testing.T) {
	t.Parallel()

	var a APReq

	b, err := hex.DecodeString(testdata.MarshaledKRB5ap_req)
	require.NoError(t, err)

	require.NoError(t, a.Unmarshal(b))

	assert.Equal(t, iana.PVNO, a.PVNO)
	assert.Equal(t, msgtype.KRB_AP_REQ, a.MsgType)
	assert.Equal(t, "fedcba98", hex.EncodeToString(a.APOptions.Bytes))
	assert.Equal(t, iana.PVNO, a.Ticket.TktVNO)
	assert.Equal(t, testdata.TEST_REALM, a.Ticket.Realm)
	assert.Equal(t, nametype.KRB_NT_PRINCIPAL, a.Ticket.SName.NameType)
	assert.Equal(t, len(testdata.TEST_PRINCIPALNAME_NAMESTRING), len(a.Ticket.SName.NameString))
	assert.Equal(t, testdata.TEST_PRINCIPALNAME_NAMESTRING, a.Ticket.SName.NameString)
	assert.Equal(t, testdata.TEST_ETYPE, a.Ticket.EncPart.EType)
	assert.Equal(t, iana.PVNO, a.Ticket.EncPart.KVNO)
	assert.Equal(t, []byte(testdata.TEST_CIPHERTEXT), a.Ticket.EncPart.Cipher)
}

func TestMarshalAPReq(t *testing.T) {
	t.Parallel()

	var a APReq

	b, err := hex.DecodeString(testdata.MarshaledKRB5ap_req)
	require.NoError(t, err)

	require.NoError(t, a.Unmarshal(b))

	mb, err := a.Marshal()
	require.NoError(t, err)

	assert.Equal(t, b, mb)
}

func TestDecryptAuthenticatorShouldNotPanicOnAnEmptySName(t *testing.T) {
	t.Parallel()

	var a APReq

	assert.NotPanics(t, func() {
		_ = a.DecryptAuthenticator(apReqTestKey())
	})
}

// TestNewAPReqShouldUseTheKeyUsageOfItsPosition pins that the key usage follows the AP_REQ's position rather than
// what its ticket names. RFC 4120 Section 7.5.1 assigns 11 to an AP-REQ authenticator, and the ticket presented in
// one is a TGT whenever the exchange is the user-to-user authentication of Section 3.7.
func TestNewAPReqShouldUseTheKeyUsageOfItsPosition(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		have     func(tkt Ticket, sessionKey types.EncryptionKey, auth types.Authenticator) (APReq, error)
		sname    types.PrincipalName
		expected uint32
	}{
		{
			name:     "APReqWithATGT",
			have:     NewAPReq,
			sname:    types.PrincipalName{NameType: nametype.KRB_NT_SRV_INST, NameString: []string{testKrbtgt, testRealm}},
			expected: keyusage.AP_REQ_AUTHENTICATOR,
		},
		{
			name:     "PATGSReqWithAServiceTicket",
			have:     newAPReqPATGSReq,
			sname:    types.PrincipalName{NameType: nametype.KRB_NT_PRINCIPAL, NameString: []string{testHTTPService, testHTTPHost}},
			expected: keyusage.TGS_REQ_PA_TGS_REQ_AP_REQ_AUTHENTICATOR,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			key := apReqTestKey()

			apReq, err := tc.have(Ticket{Realm: testRealm, SName: tc.sname}, key, apReqTestAuthenticator(t))
			require.NoError(t, err)

			_, err = crypto.DecryptEncPart(apReq.EncryptedAuthenticator, key, tc.expected)
			require.NoError(t, err, "the authenticator takes key usage %d whatever its ticket names", tc.expected)
		})
	}
}

func TestNewAPReqShouldOmitTheKeyVersionOfTheAuthenticator(t *testing.T) {
	t.Parallel()

	svc := Ticket{
		Realm:   testRealm,
		SName:   types.PrincipalName{NameType: nametype.KRB_NT_PRINCIPAL, NameString: []string{testHTTPService, testHTTPHost}},
		EncPart: types.EncryptedData{KVNO: 7},
	}

	apReq, err := NewAPReq(svc, apReqTestKey(), apReqTestAuthenticator(t))
	require.NoError(t, err)

	assert.Zero(t, apReq.EncryptedAuthenticator.KVNO)
	assert.Equal(t, 7, apReq.Ticket.EncPart.KVNO)
}

// RFC 4120 Section 3.2.3 and Section 7.1.
func TestAPReqVerifyShouldCheckNetBIOSAddresses(t *testing.T) {
	t.Parallel()

	netBIOS := types.HostAddress{AddrType: addrtype.NetBios, Address: []byte("WORKSTATION    \x00")}
	client := types.HostAddressFromNetIP([]byte{198, 51, 100, 7})
	other := types.HostAddressFromNetIP([]byte{192, 0, 2, 1})
	ignore := []VerifyOption{IgnoreNetBIOSTicketAddresses()}

	testCases := []struct {
		name     string
		have     types.HostAddresses
		opts     []VerifyOption
		expected bool
	}{
		{name: "OnlyNetBIOS", have: types.HostAddresses{netBIOS}},
		{name: "OnlyNetBIOSWhenIgnoring", have: types.HostAddresses{netBIOS}, opts: ignore, expected: true},
		{name: "WithThatOfTheClient", have: types.HostAddresses{netBIOS, client}, expected: true},
		{name: "WithThatOfTheClientWhenIgnoring", have: types.HostAddresses{netBIOS, client}, opts: ignore, expected: true},
		{name: "WithAnotherWhenIgnoring", have: types.HostAddresses{netBIOS, other}, opts: ignore},
		{name: "NoneWhenIgnoring", opts: ignore, expected: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			req, kt := addressedAPReq(t, tc.have)

			ok, err := req.Verify(kt, time.Minute, client, nil, tc.opts...)
			assert.Equal(t, tc.expected, ok)

			if tc.expected {
				require.NoError(t, err)

				return
			}

			var kerr KRBError
			require.ErrorAs(t, err, &kerr)
			assert.Equal(t, errorcode.KRB_AP_ERR_BADADDR, kerr.ErrorCode)
		})
	}
}

func apReqTestKey() types.EncryptionKey {
	return types.EncryptionKey{KeyType: etypeID.AES256_CTS_HMAC_SHA1_96, KeyValue: bytes.Repeat([]byte{0x0E}, 32)}
}

func apReqTestAuthenticator(t *testing.T) types.Authenticator {
	t.Helper()

	auth, err := types.NewAuthenticator(testRealm,
		types.PrincipalName{NameType: nametype.KRB_NT_PRINCIPAL, NameString: []string{testUser}})
	require.NoError(t, err)

	return auth
}

func addressedAPReq(t *testing.T, addresses types.HostAddresses) (APReq, *keytab.Keytab) {
	t.Helper()

	sname := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, testHTTPService+"/"+testHTTPHost)
	now := time.Now().UTC()

	kt := keytab.New()
	require.NoError(t, kt.AddEntry(sname.PrincipalNameString(), testRealm, "password", now, 1, etypeID.AES256_CTS_HMAC_SHA1_96))

	auth := apReqTestAuthenticator(t)

	tkt, sessionKey, err := NewTicket(auth.CName, auth.CRealm, sname, testRealm, types.NewKrbFlags(), kt,
		etypeID.AES256_CTS_HMAC_SHA1_96, 1, now, now, now.Add(time.Hour), now.Add(2*time.Hour))
	require.NoError(t, err)
	require.NoError(t, tkt.DecryptEncPart(kt, &sname))

	tkt.DecryptedEncPart.CAddr = addresses

	b, err := asn1.Marshal(tkt.DecryptedEncPart, asn1.WithMarshalSlicePreserveTypes(true), asn1.WithMarshalSliceAllowStrings(true))
	require.NoError(t, err)

	key, kvno, err := kt.GetEncryptionKey(sname, testRealm, 1, etypeID.AES256_CTS_HMAC_SHA1_96)
	require.NoError(t, err)

	tkt.EncPart, err = crypto.GetEncryptedData(asn1tools.AddASNAppTag(b, asn1apptag.EncTicketPart), key, keyusage.KDC_REP_TICKET, kvno)
	require.NoError(t, err)

	req, err := NewAPReq(tkt, sessionKey, auth)
	require.NoError(t, err)

	return req, kt
}
