// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"encoding/hex"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/asn1tools"
	"github.com/go-krb5/krb5/iana/adtype"
	"github.com/go-krb5/krb5/iana/errorcode"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/keytab"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/pac"
	"github.com/go-krb5/krb5/test/testdata"
	"github.com/go-krb5/krb5/types"
)

func TestVerifyAPREQShouldRefuseAnAddressedTicketWithoutAClientAddress(t *testing.T) {
	t.Parallel()

	req, kt := interopAPReq(t, func(etp *messages.EncTicketPart) {
		etp.CAddr = types.HostAddresses{types.HostAddressFromNetIP([]byte{192, 0, 2, 1})}
	})

	ok, creds, err := VerifyAPREQ(req, NewSettings(kt))
	assert.False(t, ok)
	assert.Nil(t, creds)
	require.Error(t, err)
	assert.Equal(t, errorcode.KRB_AP_ERR_BADADDR, err.(messages.KRBError).ErrorCode)
}

func TestVerifyAPREQShouldIgnoreTicketAddressesWithoutAClientAddressWhenSet(t *testing.T) {
	t.Parallel()

	req, kt := interopAPReq(t, func(etp *messages.EncTicketPart) {
		etp.CAddr = types.HostAddresses{types.HostAddressFromNetIP([]byte{192, 0, 2, 1})}
	})

	ok, creds, err := VerifyAPREQ(req, NewSettings(kt, IgnoreTicketAddressesWithoutClientAddress(true)))
	require.NoError(t, err)
	assert.True(t, ok)
	require.NotNil(t, creds)
	assert.True(t, creds.Authenticated())
}

func TestVerifyAPREQShouldStillCheckTicketAddressesAgainstAKnownClientAddressWhenIgnoring(t *testing.T) {
	t.Parallel()

	req, kt := interopAPReq(t, func(etp *messages.EncTicketPart) {
		etp.CAddr = types.HostAddresses{types.HostAddressFromNetIP([]byte{192, 0, 2, 1})}
	})

	h, err := types.GetHostAddress("198.51.100.7:1234")
	require.NoError(t, err)

	ok, creds, err := VerifyAPREQ(req, NewSettings(kt, ClientAddress(h), IgnoreTicketAddressesWithoutClientAddress(true)))
	assert.False(t, ok)
	assert.Nil(t, creds)
	require.Error(t, err)
	assert.Equal(t, errorcode.KRB_AP_ERR_BADADDR, err.(messages.KRBError).ErrorCode)
}

func TestVerifyAPREQShouldReturnNoCredentialsWithAnError(t *testing.T) {
	t.Parallel()

	inner, err := asn1tools.Marshal(types.AuthorizationData{{ADType: adtype.ADWin2KPAC, ADData: []byte{0x01}}})
	require.NoError(t, err)

	req, kt := interopAPReq(t, func(etp *messages.EncTicketPart) {
		etp.AuthorizationData = types.AuthorizationData{{ADType: adtype.ADIfRelevant, ADData: inner}}
	})

	ok, creds, err := VerifyAPREQ(req, NewSettings(kt))
	assert.False(t, ok)
	assert.Error(t, err)
	assert.Nil(t, creds)
}

func TestSettingsInteroperabilityOptionsShouldDefaultToTheSpecification(t *testing.T) {
	t.Parallel()

	s := NewSettings(keytab.New())
	assert.False(t, s.AcceptPACWithoutLogonInfo())
	assert.False(t, s.IgnoreTicketAddressesWithoutClientAddress())
	assert.False(t, s.AcceptDistinctAuthenticatorsWithSameTime())

	s = NewSettings(keytab.New(), AcceptPACWithoutLogonInfo(true), IgnoreTicketAddressesWithoutClientAddress(true),
		AcceptDistinctAuthenticatorsWithSameTime(true))
	assert.True(t, s.AcceptPACWithoutLogonInfo())
	assert.True(t, s.IgnoreTicketAddressesWithoutClientAddress())
	assert.True(t, s.AcceptDistinctAuthenticatorsWithSameTime())
}

func TestADCredentialsShouldAcceptAPACWithoutLogonInfo(t *testing.T) {
	t.Parallel()

	p := pac.PACType{S4UDelegationInfo: &pac.S4UDelegationInfo{}}

	require.NotPanics(t, func() {
		ad := adCredentials(p)
		assert.Empty(t, ad.EffectiveName)
		assert.Empty(t, ad.GroupMembershipSIDs)
	})
}

func interopAPReq(t *testing.T, edit func(etp *messages.EncTicketPart)) (*messages.APReq, *keytab.Keytab) {
	t.Helper()

	cl := getClient(t)
	sname := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "HTTP/host.test.gokrb5")

	b, err := hex.DecodeString(testdata.HTTP_KEYTAB)
	require.NoError(t, err)

	kt := keytab.New()
	require.NoError(t, kt.Unmarshal(b))

	st := time.Now().UTC()

	tkt, sessionKey, err := messages.NewTicket(cl.Credentials.CName(), cl.Credentials.Domain(), sname, "TEST.GOKRB5",
		types.NewKrbFlags(), kt, 18, 1, st, st, st.Add(24*time.Hour), st.Add(48*time.Hour))
	require.NoError(t, err)

	require.NoError(t, tkt.DecryptEncPart(kt, &sname))

	etp := tkt.DecryptedEncPart
	edit(&etp)
	tkt.EncPart = resealEncTicketPart(t, etp, kt, sname)

	req, err := messages.NewAPReq(tkt, sessionKey, newTestAuthenticator(t, *cl.Credentials))
	require.NoError(t, err)

	return &req, kt
}
