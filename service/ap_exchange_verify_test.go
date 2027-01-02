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
	"github.com/go-krb5/krb5/credentials"
	"github.com/go-krb5/krb5/iana/addrtype"
	"github.com/go-krb5/krb5/iana/adtype"
	"github.com/go-krb5/krb5/iana/errorcode"
	"github.com/go-krb5/krb5/iana/flags"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/internal/fixture"
	"github.com/go-krb5/krb5/keytab"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/pac"
	"github.com/go-krb5/krb5/types"
)

func TestVerifyAPREQShouldRefuseAnAddressedTicket(t *testing.T) {
	t.Parallel()

	h, err := types.GetHostAddress("198.51.100.7:1234")
	require.NoError(t, err)

	testCases := []struct {
		name string
		have []func(*Settings)
	}{
		{name: "WithoutAClientAddress"},
		{name: "WithAnotherClientAddressWhenIgnoring", have: []func(*Settings){ClientAddress(h), IgnoreTicketAddressesWithoutClientAddress(true)}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			req, kt := interopAPReq(t, func(etp *messages.EncTicketPart) {
				etp.CAddr = types.HostAddresses{types.HostAddressFromNetIP([]byte{192, 0, 2, 1})}
			})

			ok, creds, err := VerifyAPREQ(req, NewSettings(kt, tc.have...))
			assert.False(t, ok)
			assert.Nil(t, creds)
			require.Error(t, err)
			assert.Equal(t, errorcode.KRB_AP_ERR_BADADDR, err.(messages.KRBError).ErrorCode)
		})
	}
}

// RFC 4120 Section 3.2.3 and Section 7.1.
func TestVerifyAPREQShouldCheckNetBIOSAddresses(t *testing.T) {
	t.Parallel()

	netBIOS := types.HostAddress{AddrType: addrtype.NetBios, Address: []byte("WORKSTATION    \x00")}
	client := types.HostAddressFromNetIP([]byte{198, 51, 100, 7})
	other := types.HostAddressFromNetIP([]byte{192, 0, 2, 1})

	testCases := []struct {
		name    string
		have    types.HostAddresses
		ignore  bool
		require bool
		refused bool
	}{
		{name: "OnlyNetBIOS", have: types.HostAddresses{netBIOS}, refused: true},
		{name: "OnlyNetBIOSWhenIgnoring", have: types.HostAddresses{netBIOS}, ignore: true},
		{name: "OnlyNetBIOSWhenIgnoringAndRequired", have: types.HostAddresses{netBIOS}, ignore: true, require: true, refused: true},
		{name: "WithThatOfTheClient", have: types.HostAddresses{netBIOS, client}, require: true},
		{name: "WithThatOfTheClientWhenIgnoring", have: types.HostAddresses{netBIOS, client}, ignore: true, require: true},
		{name: "WithAnotherWhenIgnoring", have: types.HostAddresses{netBIOS, other}, ignore: true, refused: true},
		{name: "NoneWhenIgnoring", ignore: true},
		{name: "NoneWhenIgnoringAndRequired", ignore: true, require: true, refused: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			req, kt := interopAPReq(t, func(etp *messages.EncTicketPart) { etp.CAddr = tc.have })

			ok, creds, err := VerifyAPREQ(req, NewSettings(kt, ClientAddress(client), IgnoreNetBIOSTicketAddresses(tc.ignore), RequireHostAddr(tc.require)))
			assert.Equal(t, !tc.refused, ok)

			if !tc.refused {
				require.NoError(t, err)
				assert.True(t, creds.Authenticated())

				return
			}

			assert.Nil(t, creds)

			var kerr messages.KRBError
			require.ErrorAs(t, err, &kerr)
			assert.Equal(t, errorcode.KRB_AP_ERR_BADADDR, kerr.ErrorCode)
		})
	}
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

// RFC 8062 Section 8.
func TestVerifyAPREQShouldRefuseAnonymousClientsWhenSet(t *testing.T) {
	t.Parallel()

	named := func(realm string) func(etp *messages.EncTicketPart) {
		return func(etp *messages.EncTicketPart) {
			etp.CName, etp.CRealm = types.AnonymousPrincipalName(), realm
			types.SetFlag(&etp.Flags, flags.Anonymous)
		}
	}

	testCases := []struct {
		name     string
		have     func(etp *messages.EncTicketPart)
		settings []func(*Settings)
		expected bool
	}{
		{name: "AcceptedByDefault", have: named(types.AnonymousRealm), expected: true},
		{name: "AcceptedByDefaultInAnotherRealm", have: named("TEST.GOKRB5"), expected: true},
		{name: "AnonymousRealm", have: named(types.AnonymousRealm), settings: []func(*Settings){RefuseAnonymous(true)}},
		{name: "OtherRealm", have: named("TEST.GOKRB5"), settings: []func(*Settings){RefuseAnonymous(true)}},
		{name: "OnlyTheName", have: func(etp *messages.EncTicketPart) { etp.CName = types.AnonymousPrincipalName() }, settings: []func(*Settings){RefuseAnonymous(true)}},
		{name: "OnlyTheFlag", have: func(etp *messages.EncTicketPart) { types.SetFlag(&etp.Flags, flags.Anonymous) }, settings: []func(*Settings){RefuseAnonymous(true)}},
		{name: "ClientWithAnIdentity", have: func(*messages.EncTicketPart) {}, settings: []func(*Settings){RefuseAnonymous(true)}, expected: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			req, kt := interopAPReq(t, tc.have)

			ok, creds, err := VerifyAPREQ(req, NewSettings(kt, tc.settings...))
			assert.Equal(t, tc.expected, ok)

			if tc.expected {
				require.NoError(t, err)
				assert.NotNil(t, creds)

				return
			}

			assert.Nil(t, creds)

			var krberr messages.KRBError

			require.ErrorAs(t, err, &krberr)
			assert.Equal(t, errorcode.KDC_ERR_POLICY, krberr.ErrorCode)
		})
	}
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
	assert.False(t, s.IgnoreNetBIOSTicketAddresses())
	assert.False(t, s.AcceptDistinctAuthenticatorsWithSameTime())

	s = NewSettings(keytab.New(), AcceptPACWithoutLogonInfo(true), IgnoreTicketAddressesWithoutClientAddress(true),
		IgnoreNetBIOSTicketAddresses(true), AcceptDistinctAuthenticatorsWithSameTime(true))
	assert.True(t, s.AcceptPACWithoutLogonInfo())
	assert.True(t, s.IgnoreTicketAddressesWithoutClientAddress())
	assert.True(t, s.IgnoreNetBIOSTicketAddresses())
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

	b, err := hex.DecodeString(fixture.Read(t, "../test/fixtures/gokrb5/http.keytab.hex"))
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

	req, err := messages.NewAPReq(tkt, sessionKey, newTestAuthenticator(t, *credentials.NewFromPrincipalName(etp.CName, etp.CRealm)))
	require.NoError(t, err)

	return &req, kt
}
