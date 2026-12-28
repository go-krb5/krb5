// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package interop

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/client"
	"github.com/go-krb5/krb5/credentials"
	"github.com/go-krb5/krb5/gssapi"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/keytab"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/service"
	"github.com/go-krb5/krb5/spnego"
	"github.com/go-krb5/krb5/types"
)

func TestLogin(t *testing.T) {
	forEach(t, func(i implementation) bool { return i.kdc }, func(t *testing.T, p *peer) {
		for _, etype := range p.etypes {
			testCases := []struct {
				name     string
				user     string
				settings string
				keytab   bool
			}{
				{name: "PreauthenticationOverTCP", user: "user", settings: "udp_preference_limit = 1"},
				{name: "PreauthenticationOverUDP", user: "user", settings: "udp_preference_limit = 4096"},
				{name: "NoPreauthentication", user: "plain"},
				{name: "KeytabOverTCP", user: "user", settings: "udp_preference_limit = 1", keytab: true},
				{name: "KeytabOverUDP", user: "user", settings: "udp_preference_limit = 4096", keytab: true},
				{name: "Renewable", user: "user", settings: "renew_lifetime = 2d"},
				{name: "Canonicalize", user: "user", settings: "canonicalize = true"},
			}

			for _, tc := range testCases {
				t.Run(etype+"/"+tc.name, func(t *testing.T) {
					cfg := p.config(t, only(etype), tc.settings)

					cl := client.NewWithPassword(tc.user, realm, "Passw0rd-"+tc.user, cfg)
					if tc.keytab {
						cl = client.NewWithKeytab(tc.user, realm, p.keytab(t, "user"), cfg)
					}

					defer cl.Destroy()

					require.NoError(t, cl.Login())

					_, _, err := cl.GetServiceTicket(servicePrincipal)
					require.NoError(t, err)
				})
			}
		}
	})
}

// RFC 6806 Section 6.
func TestAlias(t *testing.T) {
	forEach(t, func(i implementation) bool { return i.aliases }, func(t *testing.T, p *peer) {
		cl := p.login(t, "alias", "Passw0rd-user", "canonicalize = true")

		cname, crealm := cl.Principal()
		assert.Equal(t, "user", cname.PrincipalNameString())
		assert.Equal(t, realm, crealm)

		_, _, err := cl.GetServiceTicket(servicePrincipal)
		assert.NoError(t, err)
	})
}

// RFC 3244 Section 2.
func TestPassword(t *testing.T) {
	forEach(t, func(i implementation) bool { return i.passwords }, func(t *testing.T, p *peer) {
		tcp := "udp_preference_limit = 1"
		if p.passwordOverUDP {
			tcp = "udp_preference_limit = 2"
		}

		testCases := []struct {
			name     string
			settings string
			user     string
			have     string
			new      string
		}{
			{name: "ChangeOverUDP", settings: "udp_preference_limit = 4096", user: "chuser", have: "Passw0rd-chuser", new: "Passw0rd-second"},
			{name: "ChangeOverTCP", settings: tcp, user: "user", have: "Passw0rd-user", new: "Passw0rd-second"},
			{name: "Expired", user: "expired", have: "Passw0rd-expired", new: "Passw0rd-renewed"},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				cl := client.NewWithPassword(tc.user, realm, tc.have, p.config(t, tc.settings))
				defer cl.Destroy()

				ok, err := cl.ChangePasswd(tc.new)
				require.NoError(t, err)
				require.True(t, ok)

				p.login(t, tc.user, tc.new)
			})
		}

		t.Run("SetAsAdministrator", func(t *testing.T) {
			admin := "admin"
			if p.pac {
				admin = "Administrator"
			}

			cl := p.login(t, admin, "Passw0rd-admin")

			ok, err := cl.SetPasswd(types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "chuser"), realm, "Passw0rd-fourth")
			require.NoError(t, err)
			require.True(t, ok)

			p.login(t, "chuser", "Passw0rd-fourth")
		})
	})
}

func TestInitiator(t *testing.T) {
	forEach(t, func(i implementation) bool { return !i.application && !i.withoutAcceptor }, func(t *testing.T, p *peer) {
		for _, etype := range p.messageETypes() {
			testCases := []struct {
				name     string
				have     []spnego.KRB5TokenOption
				expected string
			}{
				{name: "Mutual", have: []spnego.KRB5TokenOption{spnego.MutualAuthentication()}, expected: "user@INTEROP.TEST||hello"},
				{name: "Delegation", have: []spnego.KRB5TokenOption{spnego.MutualAuthentication(), spnego.Delegation()}, expected: "user@INTEROP.TEST|delegated|hello"},
			}

			for _, tc := range testCases {
				t.Run(etype+"/"+tc.name, func(t *testing.T) {
					if p.limitsETypes {
						p.setEType(t, etype)
					}

					cl := p.login(t, "user", "Passw0rd-user", only(etype), "forwardable = true")
					expected := tc.expected

					switch {
					case p.withoutMessages:
						expected = strings.TrimSuffix(expected, "|hello")
					case p.reports != "":
						expected = p.reports
					case p.ignoresDelegation:
						expected = "user@INTEROP.TEST||hello"
					}

					assert.Equal(t, expected, p.initiate(t, cl, tc.have...))
				})
			}
		}
	})
}

// RFC 4757 Section 7.3.
func TestInitiatorWithoutMutualAuthentication(t *testing.T) {
	forEach(t, func(i implementation) bool {
		return !i.withoutMessages && !i.withoutLegacyMessages && !i.withoutAcceptor
	}, func(t *testing.T, p *peer) {
		if p.limitsETypes {
			p.setEType(t, rc4)
		}

		have := gssapi.AllowSharedKeystream()
		if p.startsAtZero {
			have = gssapi.InitialReceiveSequenceNumber(0)
		}

		testCases := []struct {
			name     string
			have     []gssapi.SecurityLayerOption
			expected error
		}{
			{name: "Refused", expected: gssapi.ErrSharedKeystream},
			{name: "Configured", have: []gssapi.SecurityLayerOption{have}},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				c := p.converse(t, "accept")
				s := spnego.SPNEGOClient(p.login(t, "user", "Passw0rd-user", only(rc4)), servicePrincipal, p.initiator...)

				token, err := s.InitSecContext()
				require.NoError(t, err)

				b, err := token.Marshal()
				require.NoError(t, err)

				c.put(t, b)
				c.get(t)

				session, err := s.NewSecurityLayerSession(gssapi.SecurityLayerConfidentiality, 0, tc.have...)
				require.ErrorIs(t, err, tc.expected)

				if tc.expected != nil {
					return
				}

				assert.Equal(t, "user@INTEROP.TEST||hello", c.exchange(t, session))
			})
		}
	})
}

func TestAcceptor(t *testing.T) {
	forEach(t, nil, func(t *testing.T, p *peer) {
		for _, etype := range p.messageETypes() {
			testCases := []struct {
				name string
				have []string
			}{
				{name: "Kerberos", have: []string{"init", "krb5", hostname}},
				{name: "SPNEGO", have: []string{"init", "spnego", hostname}},
				{name: "Delegation", have: []string{"init", "krb5", hostname, "deleg"}},
			}

			for _, tc := range testCases {
				if len(tc.have) > 3 && p.withoutDelegation {
					continue
				}

				t.Run(etype+"/"+tc.name, func(t *testing.T) {
					creds := p.accept(t, etype, tc.have)
					assert.Equal(t, "user", creds.UserName())
					assert.Equal(t, realm, creds.Realm())

					cc, ok := creds.DelegatedCredentials()
					require.Equal(t, len(tc.have) > 3, ok)

					if ok {
						cl, err := client.NewFromCCache(cc, p.config(t))
						require.NoError(t, err)

						_, _, err = cl.GetServiceTicket(servicePrincipal)
						assert.NoError(t, err)
					}

					if p.pac {
						assert.Equal(t, "user", creds.GetADCredentials().EffectiveName)
					}
				})
			}
		}
	})
}

func TestCredentialCache(t *testing.T) {
	forEach(t, func(i implementation) bool { return i.ccache }, func(t *testing.T, p *peer) {
		t.Run("Read", func(t *testing.T) {
			p.exec(t, "Passw0rd-user\n", "sh", "-c", "kinit -c FILE:/var/krb5/cc user || kinit.heimdal -c FILE:/var/krb5/cc --password-file=STDIN user")

			cc := new(credentials.CCache)
			require.NoError(t, cc.Unmarshal(p.file(t, "cc")))

			cl, err := client.NewFromCCache(cc, p.config(t))
			require.NoError(t, err)

			_, _, err = cl.GetServiceTicket(servicePrincipal)
			assert.NoError(t, err)
		})
	})
}

// MS-SFU Sections 3.1.5.1.1 and 3.1.5.2.1.
func TestServiceForUser(t *testing.T) {
	forEach(t, func(i implementation) bool { return i.s4u2self }, func(t *testing.T, p *peer) {
		cl := client.NewWithKeytab(servicePrincipal, realm, p.keytab(t, "service"), p.config(t, "forwardable = true"))
		if p.pac {
			cl = p.login(t, "web", "Passw0rd-web", "forwardable = true")
		}

		defer cl.Destroy()

		require.NoError(t, cl.Login())

		user := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "plain")

		if !p.s4u2proxy {
			_, _, err := cl.S4U2Self(user, realm)
			require.NoError(t, err)

			return
		}

		imp, err := cl.Impersonate(user, realm, proxied)
		require.NoError(t, err)
		assert.Equal(t, "plain", imp.CName.PrincipalNameString())
	})
}

// RFC 4120 Section 2.7.
func TestTransitedRealms(t *testing.T) {
	forEach(t, func(i implementation) bool { return i.transited }, func(t *testing.T, p *peer) {
		cfg := p.config(t, "", "[capaths]\n FAR.TEST = {\n  INTEROP.TEST = HUB.TEST\n }")

		cl := client.NewWithPassword("far", "FAR.TEST", "Passw0rd-far", cfg)
		defer cl.Destroy()

		require.NoError(t, cl.Login())

		hub, hubKey, err := cl.GetServiceTicket("krbtgt/HUB.TEST")
		require.NoError(t, err)

		_, next, err := cl.TGSREQGenerateAndExchange(types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "krbtgt/INTEROP.TEST"), "HUB.TEST", hub, hubKey, false)
		require.NoError(t, err)

		_, rep, err := cl.TGSREQGenerateAndExchange(types.NewServicePrincipalName(servicePrincipal), realm, next.Ticket, next.DecryptedEncPart.Key, false)
		require.NoError(t, err)

		testCases := []struct {
			name     string
			have     []func(*service.Settings)
			expected string
		}{
			{name: "NotPermitted", expected: "KRB_AP_PATH_NOT_ACCEPTED"},
			{name: "Permitted", have: []func(*service.Settings){service.PermitTransitedRealms("HUB.TEST")}},
			{name: "Unchecked", have: []func(*service.Settings){service.AcceptUncheckedTransitedRealms(true)}},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				cname, crealm := cl.Principal()

				auth, err := types.NewAuthenticator(crealm, cname)
				require.NoError(t, err)

				req, err := messages.NewAPReq(rep.Ticket, rep.DecryptedEncPart.Key, auth)
				require.NoError(t, err)

				ok, _, err := service.VerifyAPREQ(&req, service.NewSettings(p.keytab(t, "service"), append(tc.have, service.AcceptPACWithoutLogonInfo(true))...))
				if tc.expected != "" {
					assert.ErrorContains(t, err, tc.expected)

					return
				}

				require.NoError(t, err)
				assert.True(t, ok)
			})
		}
	})
}

func forEach(t *testing.T, can func(i implementation) bool, run func(t *testing.T, p *peer)) {
	t.Helper()

	if os.Getenv("INTEROP") != "1" {
		t.Skip("Skipping interoperability test")
	}

	for _, i := range implementations {
		if can == nil && i.application || can != nil && !can(i) {
			continue
		}

		t.Run(i.name, func(t *testing.T) {
			run(t, start(t, i))
		})
	}
}

func only(etype string) string {
	return fmt.Sprintf("default_tkt_enctypes = %[1]s\n default_tgs_enctypes = %[1]s\n permitted_enctypes = %[1]s", etype)
}

func (p *peer) keytab(t *testing.T, name string) *keytab.Keytab {
	t.Helper()

	kt := keytab.New()
	require.NoError(t, kt.Unmarshal(p.file(t, name+".keytab")))

	return kt
}

func (p *peer) login(t *testing.T, user, password string, settings ...string) *client.Client {
	t.Helper()

	cl := client.NewWithPassword(user, realm, password, p.config(t, settings...))
	t.Cleanup(cl.Destroy)
	require.NoError(t, cl.Login())

	return cl
}

func (p *peer) file(t *testing.T, name string) []byte {
	t.Helper()

	dir := t.TempDir()
	path := filepath.Join(dir, strings.ReplaceAll(name, "/", "_"))
	docker(t, "cp", "-q", p.id+":/var/krb5/"+name, path)

	b, err := os.ReadFile(path)
	require.NoError(t, err)

	return b
}
