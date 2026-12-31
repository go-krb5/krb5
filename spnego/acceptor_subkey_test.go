// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package spnego

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/gssapi"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/service"
	"github.com/go-krb5/krb5/types"
)

func TestAPRepTokenAssertsNoSubkeyByDefault(t *testing.T) {
	t.Parallel()

	key := mutualSessionKey(0x41)

	mt, _ := verifiedAPREQ(t, key)
	assert.Empty(t, apRepPart(t, mt, key).Subkey.KeyValue)

	mt, _ = verifiedAPREQ(t, key)
	mt.settings = service.NewSettings(nil)
	assert.Empty(t, apRepPart(t, mt, key).Subkey.KeyValue)
}

func TestAPRepTokenAssertsAnAcceptorSubkeyWhenConfigured(t *testing.T) {
	t.Parallel()

	key := mutualSessionKey(0x42)

	mt, auth := verifiedAPREQ(t, key)
	mt.settings = service.NewSettings(nil, service.AssertAcceptorSubkey(true))

	enc := apRepPart(t, mt, key)
	require.NotEmpty(t, enc.Subkey.KeyValue)

	base := auth.SubKey
	if len(base.KeyValue) == 0 {
		base = key
	}

	assert.Equal(t, base.KeyType, enc.Subkey.KeyType)
	assert.Len(t, enc.Subkey.KeyValue, len(base.KeyValue))
	assert.NotEqual(t, base.KeyValue, enc.Subkey.KeyValue)
	assert.NotEqual(t, key.KeyValue, enc.Subkey.KeyValue)
	assert.Equal(t, enc.Subkey, apRepPart(t, mt, key).Subkey)

	other, _ := verifiedAPREQ(t, key)
	other.settings = mt.settings

	assert.NotEqual(t, enc.Subkey.KeyValue, apRepPart(t, other, key).Subkey.KeyValue)
}

func TestAPRepTokenAssertsASubkeyOfTheSessionKeyTypeWithoutAnInitiatorSubkey(t *testing.T) {
	t.Parallel()

	key := types.EncryptionKey{KeyType: etypeID.AES128_CTS_HMAC_SHA1_96, KeyValue: make([]byte, 16)}

	mt, _ := verifiedAPREQ(t, key)
	mt.APReq.Authenticator.SubKey = types.EncryptionKey{}
	mt.settings = service.NewSettings(nil, service.AssertAcceptorSubkey(true))

	enc := apRepPart(t, mt, key)
	assert.Equal(t, etypeID.AES128_CTS_HMAC_SHA1_96, enc.Subkey.KeyType)
	assert.Len(t, enc.Subkey.KeyValue, 16)
}

func TestAPRepTokenAssertsNoSubkeyForAnOlderEncryptionType(t *testing.T) {
	t.Parallel()

	key := mutualSessionKey(0x44)

	mt, _ := verifiedAPREQ(t, key)
	mt.APReq.Authenticator.SubKey = types.EncryptionKey{KeyType: etypeID.RC4_HMAC, KeyValue: make([]byte, 16)}
	mt.settings = service.NewSettings(nil, service.AssertAcceptorSubkey(true))

	assert.Empty(t, apRepPart(t, mt, key).Subkey.KeyValue)
}

func TestAcceptorSubkeyIsOnlyAssertedForTheAESEncryptionTypes(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		have     int32
		expected bool
	}{
		{name: "DES3CBCSHA1KD", have: etypeID.DES3_CBC_SHA1_KD, expected: false},
		{name: "RC4HMAC", have: etypeID.RC4_HMAC, expected: false},
		{name: "AES128CTSHMACSHA196", have: etypeID.AES128_CTS_HMAC_SHA1_96, expected: true},
		{name: "AES256CTSHMACSHA196", have: etypeID.AES256_CTS_HMAC_SHA1_96, expected: true},
		{name: "AES128CTSHMACSHA256128", have: etypeID.AES128_CTS_HMAC_SHA256_128, expected: true},
		{name: "AES256CTSHMACSHA384192", have: etypeID.AES256_CTS_HMAC_SHA384_192, expected: true},
		{name: "CAMELLIA128CTSCMAC", have: etypeID.CAMELLIA128_CTS_CMAC, expected: true},
		{name: "CAMELLIA256CTSCMAC", have: etypeID.CAMELLIA256_CTS_CMAC, expected: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.expected, acceptorSubkeyEType(tc.have))
		})
	}
}

func TestAcceptorSubkeyIsNotAssertedWithoutMutualAuthentication(t *testing.T) {
	t.Parallel()

	mt := mutualAPREQ(t, false, false)
	mt.settings = service.NewSettings(nil, service.AssertAcceptorSubkey(true))

	rep, err := acceptorAPRep(mt)
	require.NoError(t, err)
	assert.Nil(t, rep)

	subkey, err := mt.assertedSubkey()
	require.NoError(t, err)
	assert.Empty(t, subkey.KeyValue)
}

func TestInitiatorUsesTheAssertedAcceptorSubkey(t *testing.T) {
	t.Parallel()

	key := mutualSessionKey(0x43)

	mt, auth := verifiedAPREQ(t, key)
	mt.settings = service.NewSettings(nil, service.AssertAcceptorSubkey(true))

	b, err := mt.APRepToken()
	require.NoError(t, err)

	nt := NegTokenResp{
		NegState:      asn1.Enumerated(NegStateAcceptCompleted),
		SupportedMech: gssapi.OIDKRB5.OID(),
		ResponseToken: b,
	}

	nb, err := nt.Marshal()
	require.NoError(t, err)

	init := initiatorOf(key, auth)
	require.NoError(t, init.VerifyMutual(nb))

	subkey, err := mt.assertedSubkey()
	require.NoError(t, err)

	pk, acceptorSubkey, err := init.protocolKey()
	require.NoError(t, err)
	assert.True(t, acceptorSubkey)
	assert.Equal(t, subkey, pk)
}

func TestSPNEGOKRB5AuthenticateProtectsItsMechListMICWithTheAcceptorSubkey(t *testing.T) {
	t.Parallel()

	imp, _ := impersonation(t)
	init := SPNEGOClient(kdclessClient(t), impersonationSPN, OnBehalfOf(imp), MutualAuthentication())

	nt, payload := negotiateWithMechListMIC(t, init, imp.SessionKey, service.AssertAcceptorSubkey(true))
	require.NotEmpty(t, nt.ResponseToken)
	require.NotEmpty(t, nt.MechListMIC)

	b, err := nt.Marshal()
	require.NoError(t, err)
	require.NoError(t, init.VerifyMutual(b))
	require.NotEmpty(t, init.acceptorSubkey.KeyValue)

	_, err = verifyMechListMIC(nt.MechListMIC, payload, init.acceptorSubkey, true, true)
	assert.NoError(t, err)
	_, err = verifyMechListMIC(nt.MechListMIC, payload, imp.SessionKey, true, false)
	assert.Error(t, err)
}

func TestSPNEGOKRB5AuthenticateKeepsTheInitiatorKeyWithoutMutualAuthentication(t *testing.T) {
	t.Parallel()

	imp, _ := impersonation(t)
	init := SPNEGOClient(kdclessClient(t), impersonationSPN, OnBehalfOf(imp))

	nt, payload := negotiateWithMechListMIC(t, init, imp.SessionKey, service.AssertAcceptorSubkey(true))
	assert.Empty(t, nt.ResponseToken)
	require.NotEmpty(t, nt.MechListMIC)

	_, err := verifyMechListMIC(nt.MechListMIC, payload, imp.SessionKey, true, false)
	assert.NoError(t, err)
}

func TestAcceptSecContextAssertsTheAcceptorSubkeyForAHeldMechToken(t *testing.T) {
	t.Parallel()

	imp, _ := impersonation(t)
	init := SPNEGOClient(kdclessClient(t), impersonationSPN, OnBehalfOf(imp), MutualAuthentication())

	ct, err := init.InitSecContext()
	require.NoError(t, err)

	st := ct.(*SPNEGOToken)
	require.NotNil(t, st.NegTokenInit.mechToken)

	ok, _, status := SPNEGOService(testKeytab(t), service.AssertAcceptorSubkey(true)).AcceptSecContext(st)
	require.True(t, ok, status.Message)
	require.Equal(t, gssapi.StatusComplete, status.Code, status.Message)

	b, err := st.ResponseToken()
	require.NoError(t, err)
	require.NoError(t, init.VerifyMutual(b))
	assert.NotEmpty(t, init.acceptorSubkey.KeyValue)
}

func apRepPart(t *testing.T, mt *KRB5Token, key types.EncryptionKey) messages.EncAPRepPart {
	t.Helper()

	b, err := mt.APRepToken()
	require.NoError(t, err)

	var rep KRB5Token

	require.NoError(t, rep.Unmarshal(b))

	plain, err := crypto.DecryptEncPart(rep.APRep.EncPart, key, keyusage.AP_REP_ENCPART)
	require.NoError(t, err)

	var enc messages.EncAPRepPart

	require.NoError(t, enc.Unmarshal(plain))

	return enc
}

func negotiateWithMechListMIC(t *testing.T, init *SPNEGO, key types.EncryptionKey, settings ...func(*service.Settings)) (NegTokenResp, []byte) {
	t.Helper()

	ct, err := init.InitSecContext()
	require.NoError(t, err)

	n := ct.(*SPNEGOToken).NegTokenInit
	n.MechTypes = append(n.MechTypes, oidNTLMSSP)
	init.mechTypes = n.MechTypes

	payload, err := mechListMICPayload(nil, n.MechTypes)
	require.NoError(t, err)

	n.MechListMIC, err = newMechListMIC(payload, key, false)
	require.NoError(t, err)

	resp := negotiateOverHTTP(t, testKeytab(t), n, settings...)
	require.Equal(t, http.StatusOK, resp.Code, "body: %s", resp.Body.String())

	return negTokenRespFromHeader(t, resp.Header().Get(HTTPHeaderAuthResponse)), payload
}
