// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package messages

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/config"
	"github.com/go-krb5/krb5/credentials"
	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/keytab"
	"github.com/go-krb5/krb5/types"
)

// A reply is only proof of a login if it is encrypted with the key of the principal that logs in, whoever it names.
func TestASRepShouldOnlyUseTheKeyOfTheRequestedPrincipal(t *testing.T) {
	const realm = "TEST.GOKRB5"

	kt := keytab.New()
	require.NoError(t, kt.AddEntry("alias", realm, "alias-password", time.Now(), 1, etypeID.AES256_CTS_HMAC_SHA1_96))
	require.NoError(t, kt.AddEntry("other", realm, "other-password", time.Now(), 1, etypeID.AES256_CTS_HMAC_SHA1_96))
	require.NoError(t, kt.AddEntry("other", realm, "other-password", time.Now(), 1, etypeID.AES128_CTS_HMAC_SHA1_96))

	testCases := []struct {
		name     string
		key      string
		etype    int32
		expected string
	}{
		{"ShouldAcceptTheKeyOfTheRequested", "alias", etypeID.AES256_CTS_HMAC_SHA1_96, ""},
		{"ShouldRefuseTheKeyOfTheOneInTheReply", "other", etypeID.AES256_CTS_HMAC_SHA1_96, "error decrypting AS_REP encrypted part"},
		{"ShouldRefuseItWhereTheRequestedHasNone", "other", etypeID.AES128_CTS_HMAC_SHA1_96, "matching key not found in keytab"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			key, _, err := kt.GetEncryptionKey(types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, tc.key), realm, 1, tc.etype)
			require.NoError(t, err)

			now := time.Now().UTC()
			part := EncKDCRepPart{Key: key, Flags: types.NewKrbFlags(), AuthTime: now, EndTime: now.Add(time.Hour), SRealm: realm, SName: types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "krbtgt/"+realm)}

			b, err := part.Marshal()
			require.NoError(t, err)

			enc, err := crypto.GetEncryptedData(b, key, keyusage.AS_REP_ENCPART, 1)
			require.NoError(t, err)

			rep := ASRep{KDCRepFields{CName: types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "other"), CRealm: realm, EncPart: enc}}

			_, err = rep.DecryptEncPart(credentials.New("alias", realm).WithKeytab(kt))
			if tc.expected == "" {
				assert.NoError(t, err)
				return
			}

			assert.ErrorContains(t, err, tc.expected)
		})
	}
}

// The encoding doesn't name the client, RFC 4120 Section 5.4.1, and Section 3.1.5 has the reply compared with it.
func TestTGSRepVerifyShouldNeedTheClientOfADecodedRequest(t *testing.T) {
	sname := types.NewServicePrincipalName("HTTP/host.test.gokrb5")
	sent, rep := tgsExchangeFor(sname, sname)
	cname := sent.clientName()

	sent.PVNO, sent.MsgType = 5, 12
	sent.ReqBody.CName = types.PrincipalName{}

	b, err := sent.Marshal()
	require.NoError(t, err)

	var req TGSReq

	require.NoError(t, req.Unmarshal(b))

	_, err = rep.Verify(config.New(), req)
	require.ErrorContains(t, err, "CName in response does not match")

	req.ReqBody.CName = cname

	ok, err := rep.Verify(config.New(), req)
	require.NoError(t, err)
	assert.True(t, ok)
}

func TestTGSReqUnmarshalShouldNotKeepTheClientOfAnEarlierRequest(t *testing.T) {
	sname := types.NewServicePrincipalName("HTTP/host.test.gokrb5")
	req, _ := tgsExchangeFor(sname, sname)
	req.client = types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "earlier")

	other, err := NewASReqForTGT("TEST.GOKRB5", config.New(), types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "later"))
	require.NoError(t, err)

	b, err := (&TGSReq{KDCReqFields{PVNO: 5, MsgType: 12, ReqBody: other.ReqBody}}).Marshal()
	require.NoError(t, err)

	require.NoError(t, req.Unmarshal(b))
	assert.Equal(t, "later", req.clientName().PrincipalNameString())
}
