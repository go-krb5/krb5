// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

//nolint:goconst // These are tests, although other packages run them.
package suite

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/client"
	"github.com/go-krb5/krb5/messages"
)

// RFC 6113 Section 5.4.
func testFASTLogin(t *testing.T, p *Peer) {
	nonconforming := client.AcceptNonconformingFAST(p.NonconformingFAST)

	for _, etype := range p.ETypes {
		// Its KDC refuses such a request.
		if p.NonconformingFAST && etype == DES3 {
			continue
		}

		testCases := []struct {
			name     string
			user     string
			settings string
			keytab   bool
		}{
			{name: "PreauthenticationOverTCP", user: "user", settings: "udp_preference_limit = 1"},
			{name: "PreauthenticationOverUDP", user: "user", settings: "udp_preference_limit = 4096"},
			{name: "NoPreauthentication", user: "plain"},
			{name: "Keytab", user: "user", keytab: true},
			{name: "Canonicalize", user: "user", settings: "canonicalize = true"},
		}

		for _, tc := range testCases {
			t.Run(etype+"/"+tc.name, func(t *testing.T) {
				cfg := p.Config(t, Only(etype), tc.settings)
				armor := client.FASTArmor(p.Login(t, "plain", "Passw0rd-plain", Only(etype)))

				cl := client.NewWithPassword(tc.user, Realm, "Passw0rd-"+tc.user, cfg, armor, nonconforming)
				if tc.keytab {
					cl = client.NewWithKeytab(tc.user, Realm, p.Keytab(t, "user"), cfg, armor, nonconforming)
				}

				defer cl.Destroy()

				require.NoError(t, cl.Login())
				require.NoError(t, cl.Login(), "with the salt and encryption type of the first login")

				_, _, err := cl.GetServiceTicket(ServicePrincipal)
				require.NoError(t, err)
			})
		}
	}

	// RFC 6113 Section 5.4.6.
	if p.NonconformingFAST {
		t.Run("UnstrengthenedKey", func(t *testing.T) {
			cl := client.NewWithPassword("user", Realm, "Passw0rd-user", p.Config(t), client.FASTArmor(p.Login(t, "plain", "Passw0rd-plain")))
			defer cl.Destroy()

			assert.ErrorIs(t, cl.Login(), messages.ErrUnstrengthenedKey)
		})
	}

	t.Run("MixedEncryptionTypes", func(t *testing.T) {
		host := p.Login(t, "plain", "Passw0rd-plain", Only(p.ETypes[1]))

		cl := client.NewWithPassword("user", Realm, "Passw0rd-user", p.Config(t, Only(p.ETypes[0])), client.FASTArmor(host), nonconforming)
		defer cl.Destroy()

		require.NoError(t, cl.Login())
	})
}

// RFC 6113 Section 5.4.2.
func withFAST(run func(t *testing.T, p *Peer)) func(t *testing.T, p *Peer) {
	return func(t *testing.T, p *Peer) {
		host := p.Login(t, "plain", "Passw0rd-plain")
		p.Settings = []func(*client.Settings){client.FASTArmor(host), client.AcceptNonconformingFAST(p.NonconformingFAST)}

		run(t, p)
	}
}

func testFASTTransitedRealms(t *testing.T, p *Peer) {
	host := client.NewWithPassword("far", "FAR.TEST", "Passw0rd-far", p.Config(t))
	t.Cleanup(host.Destroy)

	p.Settings = []func(*client.Settings){client.FASTArmor(host)}

	testTransitedRealms(t, p)
}

// RFC 6113 Section 5.4.4.
func testFASTRefusals(t *testing.T, p *Peer) {
	testCases := []struct {
		name     string
		user     string
		password string
		expected string
	}{
		{name: "WrongPassword", user: "user", password: "Passw0rd-wrong", expected: "KDC_ERR_PREAUTH_FAILED"},
		{name: "UnknownClient", user: "nobody", password: "Passw0rd-nobody", expected: "KDC_ERR_C_PRINCIPAL_UNKNOWN"},
		{name: "ExpiredPassword", user: "expired", password: "Passw0rd-expired", expected: "KDC_ERR_KEY_EXPIRED"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			cl := client.NewWithPassword(tc.user, Realm, tc.password, p.Config(t), client.FASTArmor(p.Login(t, "plain", "Passw0rd-plain")))
			defer cl.Destroy()

			expected := tc.expected
			if tc.name == "WrongPassword" && p.NonconformingFAST {
				expected = "KRB_AP_ERR_BAD_INTEGRITY"
			}

			err := cl.Login()
			assert.ErrorContains(t, err, expected)
			assert.NotErrorIs(t, err, messages.ErrNoFAST)
		})
	}
}

// RFC 6113 Section 5.4.4.
func testFASTUnknownService(t *testing.T, p *Peer) {
	_, _, err := p.Login(t, "user", "Passw0rd-user").GetServiceTicket("HTTP/unknown.interop.test")
	assert.ErrorContains(t, err, "KDC_ERR_S_PRINCIPAL_UNKNOWN")
	assert.NotErrorIs(t, err, messages.ErrNoFAST)
}

// RFC 6113 Section 5.4.3.
func testWithoutFAST(t *testing.T, p *Peer) {
	for _, user := range []string{"user", "plain"} {
		t.Run(user, func(t *testing.T) {
			cl := client.NewWithPassword(user, Realm, "Passw0rd-"+user, p.Config(t), client.FASTArmor(p.Login(t, "plain", "Passw0rd-plain")))
			defer cl.Destroy()

			assert.ErrorIs(t, cl.Login(), messages.ErrNoFAST)
		})
	}
}
