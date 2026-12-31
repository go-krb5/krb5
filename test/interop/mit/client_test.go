// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package mit

import (
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/client"
	"github.com/go-krb5/krb5/credentials"
	"github.com/go-krb5/krb5/gssapi"
	"github.com/go-krb5/krb5/service"
	"github.com/go-krb5/krb5/spnego"

	"github.com/go-krb5/krb5/test/interop/internal/suite"
)

func TestClientFindsAKDC(t *testing.T) {
	p := suite.Start(t, implementation)

	testCases := []struct {
		name     string
		have     []string
		expected string
	}{
		{name: "Next", have: []string{"127.0.0.1:1", "127.0.0.1:2", p.IP + ":88"}},
		{name: "None", have: []string{"127.0.0.1:1"}, expected: "Networking_Error"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := p.Config(t)
			cfg.Realms[0].KDC = tc.have

			cl := client.NewWithKeytab("user", suite.Realm, p.Keytab(t, "user"), cfg)
			defer cl.Destroy()

			err := cl.Login()
			if tc.expected != "" {
				assert.ErrorContains(t, err, tc.expected)

				return
			}

			assert.NoError(t, err)
		})
	}
}

func TestClientIsSafeForConcurrentUse(t *testing.T) {
	p := suite.Start(t, implementation)
	cl := p.Login(t, "user", "Passw0rd-user")

	var wg sync.WaitGroup

	for range 5 {
		wg.Go(func() {
			assert.NoError(t, cl.Login())

			_, _, err := cl.GetServiceTicket(suite.ServicePrincipal)
			assert.NoError(t, err)
		})
	}

	wg.Wait()

	first, key, err := cl.GetServiceTicket(suite.ServicePrincipal)
	require.NoError(t, err)

	second, cached, err := cl.GetServiceTicket(suite.ServicePrincipal)
	require.NoError(t, err)

	assert.Equal(t, first.EncPart.Cipher, second.EncPart.Cipher)
	assert.Equal(t, key, cached)
}

func TestClientRenewsItsSession(t *testing.T) {
	p := suite.Start(t, implementation)
	idle := runtime.NumGoroutine()
	cl := p.Login(t, "user", "Passw0rd-user", "ticket_lifetime = 5s", "renew_lifetime = 1h")
	kt := p.Keytab(t, "service")
	running := runtime.NumGoroutine()

	for range 4 {
		time.Sleep(3 * time.Second)

		var wg sync.WaitGroup

		for range 5 {
			wg.Go(func() {
				tkt, _, err := cl.GetServiceTicket(suite.ServicePrincipal)
				assert.NoError(t, err)
				assert.NoError(t, tkt.DecryptEncPart(kt, nil))
				assert.True(t, time.Now().Before(tkt.DecryptedEncPart.EndTime))
			})
		}

		wg.Wait()
		assertGoroutines(t, running)
	}

	cl.Destroy()

	assertGoroutines(t, idle)

	ok, err := cl.IsConfigured()
	assert.False(t, ok)
	assert.Error(t, err)
}

func TestClientUsesTheServiceTicketOfACache(t *testing.T) {
	p := suite.Start(t, implementation)
	p.Exec(t, "Passw0rd-user\n", "sh", "-c", "kinit -c FILE:/var/krb5/cc user && kvno -c FILE:/var/krb5/cc "+suite.ServicePrincipal)

	cc := new(credentials.CCache)
	require.NoError(t, cc.Unmarshal(p.File(t, "cc")))

	cfg := p.Config(t)
	cfg.Realms = nil

	cl, err := client.NewFromCCache(cc, cfg)
	require.NoError(t, err)

	defer cl.Destroy()

	p.InitiateContext(t, cl, []string{"accept"}, suite.Mutual)
}

// RFC 4120 Section 3.3.1.
func TestClientFollowsThePathToARealm(t *testing.T) {
	p := suite.Start(t, implementation)

	cl := client.NewWithPassword("far", "FAR.TEST", "Passw0rd-far", p.Config(t))
	defer cl.Destroy()

	require.NoError(t, cl.Login())

	tkt, _, err := cl.GetServiceTicket(suite.ServicePrincipal)
	require.NoError(t, err)
	require.NoError(t, tkt.DecryptEncPart(p.Keytab(t, "service"), nil))

	assert.Equal(t, "FAR.TEST", tkt.DecryptedEncPart.CRealm)
	assert.Equal(t, "HUB.TEST", string(tkt.DecryptedEncPart.Transited.Contents))
}

// RFC 5896 Section 5.
func TestClientDelegatesIfEveryRealmOnThePathAllowsIt(t *testing.T) {
	p := suite.Start(t, implementation)

	testCases := []struct {
		name     string
		first    string
		second   string
		expected bool
	}{
		{name: "Neither", first: "-", second: "-"},
		{name: "OnlyTheFirst", first: "+", second: "-"},
		{name: "OnlyTheSecond", first: "-", second: "+"},
		{name: "Both", first: "+", second: "+", expected: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// The service has the flag in every case.
			allow(t, p, "FAR.TEST", tc.first, "krbtgt/HUB.TEST")
			allow(t, p, "HUB.TEST", tc.second, "krbtgt/INTEROP.TEST")

			cl := client.NewWithPassword("far", "FAR.TEST", "Passw0rd-far", p.Config(t, "forwardable = true"))
			defer cl.Destroy()

			require.NoError(t, cl.Login())

			tkt, key, err := cl.GetServiceTicket(suite.ServicePrincipal)
			require.NoError(t, err)
			assert.Equal(t, tc.expected, cl.OKAsDelegate(tkt.SName))

			token, err := spnego.NewKRB5TokenAPREQ(cl, tkt, key, []int{gssapi.ContextFlagInteg, gssapi.ContextFlagDelegPolicy}, nil)
			require.NoError(t, err)

			ok, creds, err := service.VerifyAPREQ(&token.APReq, service.NewSettings(p.Keytab(t, "service"), service.PermitTransitedRealms("HUB.TEST"), service.AcceptPACWithoutLogonInfo(true)))
			require.NoError(t, err)
			require.True(t, ok)

			_, delegated := creds.DelegatedCredentials()
			assert.Equal(t, tc.expected, delegated)
		})
	}
}

func assertGoroutines(t *testing.T, most int) {
	t.Helper()

	for deadline := time.Now().Add(5 * time.Second); runtime.NumGoroutine() > most && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}

	assert.LessOrEqual(t, runtime.NumGoroutine(), most)
}

func allow(t *testing.T, p *suite.Peer, realm, sign, principal string) {
	t.Helper()

	p.Exec(t, "", "env", "KRB5_CONFIG=/var/krb5/krb5.conf", "KRB5_KDC_PROFILE=/var/krb5/kdc.conf", "kadmin.local", "-r", realm, "-q", "modprinc "+sign+"ok_as_delegate "+principal+"@"+realm)
}
