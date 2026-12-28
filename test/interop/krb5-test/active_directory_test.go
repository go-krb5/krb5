// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package krb5test

import (
	"bytes"
	"encoding/hex"
	"log"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/client"
	"github.com/go-krb5/krb5/config"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/keytab"
	"github.com/go-krb5/krb5/test/testdata"
	"github.com/go-krb5/krb5/types"
)

func TestClientSuccessfulLoginAD(t *testing.T) {
	if testing.Short() {
		t.Skip("needs the domains of go-krb5/krb5-test, which are not used with -short")
	}

	testCases := []struct {
		name     string
		username string
		keytab   string
	}{
		{name: "WithPreAuth", username: "testuser1", keytab: testdata.KEYTAB_TESTUSER1_USER_GOKRB5},
		{name: "WithoutPreAuth", username: "testuser3", keytab: testdata.KEYTAB_TESTUSER3_USER_GOKRB5},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			b, err := hex.DecodeString(tc.keytab)
			require.NoError(t, err)

			kt := keytab.New()
			require.NoError(t, kt.Unmarshal(b))

			c, _ := config.NewFromString(testdata.KRB5_CONF_AD)
			cl := client.NewWithKeytab(tc.username, "USER.GOKRB5", kt, c, client.DisablePAFXFAST(true))

			require.NoError(t, cl.Login())
		})
	}
}

func TestClientGetServiceTicketAD(t *testing.T) {
	if testing.Short() {
		t.Skip("needs the domains of go-krb5/krb5-test, which are not used with -short")
	}

	b, err := hex.DecodeString(testdata.KEYTAB_TESTUSER1_USER_GOKRB5)
	require.NoError(t, err)

	kt := keytab.New()
	require.NoError(t, kt.Unmarshal(b))

	c, _ := config.NewFromString(testdata.KRB5_CONF_AD)
	cl := client.NewWithKeytab("testuser1", "USER.GOKRB5", kt, c)

	require.NoError(t, cl.Login())

	spn := "HTTP/user2.user.gokrb5"

	tkt, key, err := cl.GetServiceTicket(spn)
	require.NoError(t, err)

	assert.Equal(t, spn, tkt.SName.PrincipalNameString())
	assert.Equal(t, int32(18), key.KeyType)

	b, _ = hex.DecodeString(testdata.KEYTAB_TESTUSER2_USER_GOKRB5)
	skt := keytab.New()
	require.NoError(t, skt.Unmarshal(b))

	sname := types.PrincipalName{NameType: nametype.KRB_NT_PRINCIPAL, NameString: []string{"testuser2"}}

	assert.NoError(t, tkt.DecryptEncPart(skt, &sname))

	w := bytes.NewBufferString("")
	l := log.New(w, "", 0)

	isPAC, pac, err := tkt.GetPACType(skt, &sname, l)
	assert.NoError(t, err)

	assert.True(t, isPAC)
	assert.Equal(t, "USER", pac.KerbValidationInfo.LogonDomainName.String())
}

func TestClientGetServiceTicketADCanonicalize(t *testing.T) {
	if testing.Short() {
		t.Skip("needs the domains of go-krb5/krb5-test, which are not used with -short")
	}

	testCases := []struct {
		name            string
		have            string
		keytab          string
		account         string
		expectedKeyType int32
	}{
		{
			name:            "TrustedDomain",
			have:            "HTTP/host.res.gokrb5",
			keytab:          testdata.KEYTAB_SYSHTTP_RES_GOKRB5,
			account:         "sysHTTP",
			expectedKeyType: etypeID.ETypesByName["rc4-hmac"],
		},
		{
			name:    "UserDomain",
			have:    "HTTP/user2.user.gokrb5",
			keytab:  testdata.KEYTAB_TESTUSER2_USER_GOKRB5,
			account: "testuser2",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			b, err := hex.DecodeString(testdata.KEYTAB_TESTUSER1_USER_GOKRB5)
			require.NoError(t, err)

			kt := keytab.New()
			require.NoError(t, kt.Unmarshal(b))

			c, _ := config.NewFromString(testdata.KRB5_CONF_AD)
			c.LibDefaults.Canonicalize = true
			c.LibDefaults.DefaultTktEnctypes = []string{"rc4-hmac"}
			c.LibDefaults.DefaultTktEnctypeIDs = []int32{etypeID.ETypesByName["rc4-hmac"]}
			c.LibDefaults.DefaultTGSEnctypes = []string{"rc4-hmac"}
			c.LibDefaults.DefaultTGSEnctypeIDs = []int32{etypeID.ETypesByName["rc4-hmac"]}
			cl := client.NewWithKeytab("testuser1", "USER.GOKRB5", kt, c, client.DisablePAFXFAST(true))

			require.NoError(t, cl.Login())

			tkt, key, err := cl.GetServiceTicket(tc.have)
			require.NoError(t, err)

			assert.Equal(t, tc.have, tkt.SName.PrincipalNameString())

			if tc.expectedKeyType != 0 {
				assert.Equal(t, tc.expectedKeyType, key.KeyType)
			}

			b, err = hex.DecodeString(tc.keytab)
			require.NoError(t, err)

			skt := keytab.New()
			require.NoError(t, skt.Unmarshal(b))

			sname := types.PrincipalName{NameType: nametype.KRB_NT_PRINCIPAL, NameString: []string{tc.account}}

			assert.NoError(t, tkt.DecryptEncPart(skt, &sname))

			w := bytes.NewBufferString("")
			l := log.New(w, "", 0)

			isPAC, pac, err := tkt.GetPACType(skt, &sname, l)
			assert.NoError(t, err)

			assert.True(t, isPAC)
			assert.Equal(t, "testuser1", pac.KerbValidationInfo.EffectiveName.Value)
		})
	}
}
