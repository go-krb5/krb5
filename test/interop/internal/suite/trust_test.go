// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package interop

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/client"
	"github.com/go-krb5/krb5/config"
	"github.com/go-krb5/krb5/credentials"
	"github.com/go-krb5/krb5/gssapi"
	"github.com/go-krb5/krb5/iana/flags"
	"github.com/go-krb5/krb5/service"
	"github.com/go-krb5/krb5/spnego"
	"github.com/go-krb5/krb5/types"
)

func TestTrust(t *testing.T) {
	forEach(t, func(i implementation) bool { return i.trusts }, func(t *testing.T, p *peer) {
		partner := run(t, implementation{name: "mit"}, "--entrypoint", "/partner.sh")
		p.exec(t, "", "trust", partnerRealm, partner.ip)

		const domain = "[domain_realm]\n .partner.test = PARTNER.TEST\n"

		// RFC 4120 Section 3.3.1 and RFC 6806 Section 8.
		t.Run("ServiceTicket", func(t *testing.T) {
			testCases := []struct {
				name string
				have []string
			}{
				{name: "KnownRealm", have: []string{domain}},
				{name: "Referral", have: []string{"canonicalize = true"}},
				{name: "ReferralWithoutCanonicalize"},
			}

			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					actual, _, err := p.loginAcross(t, partner, "user", realm, tc.have...).GetServiceTicket(partnerService)
					require.NoError(t, err)
					require.NoError(t, actual.DecryptEncPart(partner.keytab(t, "service"), nil))

					assert.Equal(t, partnerRealm, actual.Realm)
					assert.Equal(t, realm, actual.DecryptedEncPart.CRealm)
					assert.Equal(t, "user", actual.DecryptedEncPart.CName.PrincipalNameString())
					assert.Empty(t, actual.DecryptedEncPart.Transited.Contents)
					assert.True(t, types.IsFlagSet(&actual.DecryptedEncPart.Flags, flags.TransitedPolicyChecked))
				})
			}
		})

		t.Run("Initiator", func(t *testing.T) {
			testCases := []struct {
				name     string
				have     string
				opts     []spnego.KRB5TokenOption
				expected string
			}{
				{name: "AES256", have: aes256, expected: "user@INTEROP.TEST||hello"},
				{name: "AES128", have: aes128, expected: "user@INTEROP.TEST||hello"},
				{name: "Delegation", have: aes256, opts: []spnego.KRB5TokenOption{spnego.Delegation()}, expected: "user@INTEROP.TEST|delegated|hello"},
			}

			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					cl := p.loginAcross(t, partner, "user", realm, domain, "forwardable = true", only(tc.have))
					assert.Equal(t, tc.expected, partner.greet(t, cl, partnerService, tc.opts...))
				})
			}
		})

		// MS-PAC Section 2.4.
		t.Run("Acceptor", func(t *testing.T) {
			testCases := []struct {
				name     string
				have     bool
				expected string
			}{
				{name: "PACWithoutLogonInfo", have: true},
				{name: "PACWithoutLogonInfoRefused", expected: "PAC Info Buffers does not contain a KerbValidationInfo"},
			}

			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					p.exec(t, "Passw0rd-user\n", "kinit", "-f", "user")

					actual := acceptFrom(t, p.converse(t, "init", "spnego", "HTTP@web.partner.test", "deleg"), partner.keytab(t, "service"), false, service.AcceptPACWithoutLogonInfo(tc.have))
					if tc.expected != "" {
						assert.ErrorContains(t, actual.err, tc.expected)

						return
					}

					require.NoError(t, actual.err)
					assert.Equal(t, "user", actual.creds.UserName())
					assert.Equal(t, realm, actual.creds.Realm())
					assert.Empty(t, actual.creds.GetADCredentials().GroupMembershipSIDs)

					_, ok := actual.creds.DelegatedCredentials()
					assert.True(t, ok)
				})
			}
		})

		// MS-KILE Section 3.3.5.7.2.
		t.Run("ClientOfPartner", func(t *testing.T) {
			testCases := []struct {
				name     string
				have     string
				expected string
			}{
				{name: "PACWithoutLogonInfo", have: "-no_auth_data_required", expected: "KRB_ERR_GENERIC"},
				{name: "WithoutPAC", have: "+no_auth_data_required", expected: "KDC_ERR_TGT_REVOKED"},
			}

			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					partner.exec(t, "", "env", "KRB5_KDC_PROFILE=/var/krb5/kdc.conf", "kadmin.local", "-q", "modprinc "+tc.have+" krbtgt/INTEROP.TEST")

					_, _, err := p.loginAcross(t, partner, "partner", partnerRealm).GetServiceTicket(servicePrincipal)
					assert.ErrorContains(t, err, tc.expected)
				})
			}
		})
	})
}

// MS-PAC Section 2.5 and MS-KILE Section 3.3.5.7.3.
func TestDomainTrust(t *testing.T) {
	forEach(t, func(i implementation) bool { return i.trusts }, func(t *testing.T, p *peer) {
		partner := run(t, p.implementation, "-e", "REALM="+partnerRealm)

		p.exec(t, "", "trust", partnerRealm, partner.ip, docker(t, "exec", partner.id, "trust"))
		partner.exec(t, "", "trust", realm, p.ip, docker(t, "exec", p.id, "trust"))

		for _, d := range []*peer{p, partner} {
			d.exec(t, "", "samba-tool", "group", "add", "staff")
			d.exec(t, "", "samba-tool", "group", "addmembers", "staff", "user")
			d.exec(t, "", "samba-tool", "group", "add", "visitors", "--group-scope=Domain")
		}

		testCases := []struct {
			name    string
			home    *peer
			away    *peer
			realm   string
			domain  string
			service string
			host    string
		}{
			{name: "Outgoing", home: p, away: partner, realm: realm, domain: "INTEROP", service: partnerService, host: "HTTP@web.partner.test"},
			{name: "Incoming", home: partner, away: p, realm: partnerRealm, domain: "PARTNER", service: servicePrincipal, host: hostname},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				user := tc.home.sid(t, "user", "user")
				staff := tc.home.sid(t, "group", "staff")
				visitors := tc.away.sid(t, "group", "visitors")

				tc.away.exec(t, "", "samba-tool", "group", "addmembers", "visitors", user)

				verify := func(t *testing.T, creds *credentials.Credentials) {
					t.Helper()

					actual := creds.GetADCredentials()

					assert.Equal(t, "user", creds.UserName())
					assert.Equal(t, tc.realm, creds.Realm())
					assert.Equal(t, "user", actual.EffectiveName)
					assert.Equal(t, tc.domain, actual.LogonDomainName)
					assert.Equal(t, user, fmt.Sprintf("%s-%d", actual.LogonDomainID, actual.UserID))
					assert.Contains(t, actual.GroupMembershipSIDs, staff)
					assert.Contains(t, actual.GroupMembershipSIDs, visitors)
				}

				for _, etype := range []string{aes256, aes128} {
					t.Run("Initiator/"+etype, func(t *testing.T) {
						cl := p.loginAcross(t, partner, "user", tc.realm, only(etype))
						assert.Equal(t, "user@"+tc.realm+"||hello", tc.away.greet(t, cl, tc.service))
					})
				}

				t.Run("Delegation", func(t *testing.T) {
					cl := p.loginAcross(t, partner, "user", tc.realm, "forwardable = true")
					assert.Equal(t, "user@"+tc.realm+"|delegated|hello", tc.away.greet(t, cl, tc.service, spnego.Delegation()))
				})

				t.Run("Acceptor", func(t *testing.T) {
					tc.home.exec(t, "Passw0rd-user\n", "kinit", "-f", "user")

					actual := acceptFrom(t, tc.home.converse(t, "init", "spnego", tc.host, "deleg"), tc.away.keytab(t, "service"), false)
					require.NoError(t, actual.err)
					verify(t, actual.creds)

					_, ok := actual.creds.DelegatedCredentials()
					assert.True(t, ok)
				})

				t.Run("BothSides", func(t *testing.T) {
					token, err := spnego.SPNEGOClient(p.loginAcross(t, partner, "user", tc.realm), tc.service).InitSecContext()
					require.NoError(t, err)

					ok, ctx, status := spnego.SPNEGOService(tc.away.keytab(t, "service")).AcceptSecContext(token)
					require.True(t, ok, status)

					verify(t, ctx.Value(spnego.CTXKey).(*credentials.Credentials))
				})
			})
		}
	})
}

func (p *peer) loginAcross(t *testing.T, partner *peer, user, userRealm string, settings ...string) *client.Client {
	t.Helper()

	cfg := p.config(t, settings...)
	cfg.Realms = append(cfg.Realms, config.Realm{Realm: partnerRealm, KDC: []string{partner.ip + ":88"}})

	cl := client.NewWithPassword(user, userRealm, "Passw0rd-"+user, cfg)
	t.Cleanup(cl.Destroy)
	require.NoError(t, cl.Login())

	return cl
}

func (p *peer) greet(t *testing.T, cl *client.Client, service string, opts ...spnego.KRB5TokenOption) string {
	t.Helper()

	c := p.converse(t, "accept")
	s := spnego.SPNEGOClient(cl, service, append(opts, spnegoMutual)...)

	token, err := s.InitSecContext()
	require.NoError(t, err)

	b, err := token.Marshal()
	require.NoError(t, err)

	c.put(t, b)
	require.NoError(t, s.VerifyMutual(c.get(t)))

	session, err := s.NewSecurityLayerSession(gssapi.SecurityLayerConfidentiality, 0)
	require.NoError(t, err)

	return c.exchange(t, session)
}

func (p *peer) sid(t *testing.T, kind, name string) string {
	t.Helper()

	_, sid, ok := strings.Cut(docker(t, "exec", p.id, "samba-tool", kind, "show", name, "--attributes=objectSid"), "objectSid: ")
	require.True(t, ok)

	return strings.TrimSpace(sid)
}
