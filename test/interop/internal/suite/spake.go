// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

//nolint:goconst // These are tests, although other packages run them.
package suite

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/client"
	"github.com/go-krb5/krb5/config"
)

// RFC 9588 Sections 4.1 to 4.6.
func testSPAKELogin(t *testing.T, p *Peer) {
	kdcs := []struct {
		name string
		port string
	}{
		{name: "FullProtocol", port: "8889"},
		{name: "OptimisticChallenge", port: "8890"},
	}

	for _, etype := range p.ETypes {
		testCases := []struct {
			name     string
			settings string
			keytab   bool
			fast     bool
		}{
			{name: "OverTCP", settings: "udp_preference_limit = 1"},
			{name: "OverUDP", settings: "udp_preference_limit = 4096"},
			{name: "Keytab", keytab: true},
			{name: "FAST", fast: true},
		}

		for _, kdc := range kdcs {
			for _, tc := range testCases {
				t.Run(etype+"/"+kdc.name+"/"+tc.name, func(t *testing.T) {
					cfg := p.spakeConfig(t, kdc.port, Only(etype), tc.settings)

					var settings []func(*client.Settings)
					if tc.fast {
						settings = append(settings, client.FASTArmor(p.Login(t, "plain", "Passw0rd-plain", Only(etype))))
					}

					cl := client.NewWithPassword("user", Realm, "Passw0rd-user", cfg, settings...)
					if tc.keytab {
						cl = client.NewWithKeytab("user", Realm, p.Keytab(t, "user"), cfg, settings...)
					}

					defer cl.Destroy()

					require.NoError(t, cl.Login())
					require.NoError(t, cl.Login(), "starts with SPAKE")

					_, _, err := cl.GetServiceTicket(ServicePrincipal)
					require.NoError(t, err)
				})
			}
		}
	}
}

// RFC 9588 Sections 4, 4.3 and 10.5.
func testSPAKERefusals(t *testing.T, p *Peer) {
	testCases := []struct {
		name     string
		port     string
		user     string
		password string
		expected string
	}{
		{name: "WrongPassword", port: "8889", user: "user", password: "Passw0rd-wrong", expected: "KDC_ERR_PREAUTH_FAILED"},
		{name: "WrongPasswordAfterAnOptimisticChallenge", port: "8890", user: "user", password: "Passw0rd-wrong", expected: "KDC_ERR_PREAUTH_FAILED"},
		{name: "ExpiredPassword", port: "8889", user: "expired", password: "Passw0rd-expired", expected: "KDC_ERR_KEY_EXPIRED"},
		{name: "KDCWithoutSPAKE", port: "88", user: "user", password: "Passw0rd-user", expected: client.ErrEncryptedTimestampDisabled.Error()},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			cl := client.NewWithPassword(tc.user, Realm, tc.password, p.spakeConfig(t, tc.port))
			defer cl.Destroy()

			assert.ErrorContains(t, cl.Login(), tc.expected)
		})
	}

	for _, fast := range []bool{false, true} {
		t.Run(fmt.Sprintf("TurnedOff/FAST=%t", fast), func(t *testing.T) {
			cfg := p.spakeConfig(t, "8889", `spake_preauth_groups = ""`)
			require.Empty(t, cfg.LibDefaults.SPAKEPreauthGroups)

			for i := range cfg.Realms {
				cfg.Realms[i].DisableEncryptedTimestamp = false
			}

			var settings []func(*client.Settings)
			if fast {
				settings = append(settings, client.FASTArmor(p.Login(t, "plain", "Passw0rd-plain")))
			}

			cl := client.NewWithPassword("user", Realm, "Passw0rd-user", cfg, settings...)
			defer cl.Destroy()

			assert.ErrorContains(t, cl.Login(), "KDC_ERR_PREAUTH_")
		})
	}
}

func (p *Peer) spakeConfig(t *testing.T, port string, settings ...string) *config.Config {
	t.Helper()

	cfg := p.Config(t, settings...)

	for i := range cfg.Realms {
		if cfg.Realms[i].Realm == Realm {
			cfg.Realms[i].KDC = []string{p.IP + ":" + port}
			cfg.Realms[i].DisableEncryptedTimestamp = true
		}
	}

	return cfg
}
