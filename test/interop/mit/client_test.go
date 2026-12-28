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
		assert.LessOrEqual(t, runtime.NumGoroutine(), running)
	}

	cl.Destroy()

	for deadline := time.Now().Add(5 * time.Second); runtime.NumGoroutine() > idle && time.Now().Before(deadline); {
		time.Sleep(100 * time.Millisecond)
	}

	assert.LessOrEqual(t, runtime.NumGoroutine(), idle)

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
