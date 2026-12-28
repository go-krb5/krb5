// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package samba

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

	"github.com/go-krb5/krb5/test/interop/internal/suite"
)

func TestTrust(t *testing.T) {
	p := suite.Start(t, implementation)
	partner := suite.Start(t, suite.Implementation{Name: "mit"}, "--entrypoint", "/partner.sh")
	p.Exec(t, "", "trust", partnerRealm, partner.IP)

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
				actual, _, err := loginAcross(t, p, partner, "user", suite.Realm, tc.have...).GetServiceTicket(partnerService)
				require.NoError(t, err)
				require.NoError(t, actual.DecryptEncPart(partner.Keytab(t, "service"), nil))

				assert.Equal(t, partnerRealm, actual.Realm)
				assert.Equal(t, suite.Realm, actual.DecryptedEncPart.CRealm)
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
			{name: "AES256", have: suite.AES256, expected: "user@INTEROP.TEST||hello"},
			{name: "AES128", have: suite.AES128, expected: "user@INTEROP.TEST||hello"},
			{name: "Delegation", have: suite.AES256, opts: []spnego.KRB5TokenOption{spnego.Delegation()}, expected: "user@INTEROP.TEST|delegated|hello"},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				cl := loginAcross(t, p, partner, "user", suite.Realm, domain, "forwardable = true", suite.Only(tc.have))
				assert.Equal(t, tc.expected, greet(t, partner, cl, partnerService, tc.opts...))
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
				p.Exec(t, "Passw0rd-user\n", "kinit", "-f", "user")

				actual := suite.AcceptFrom(t, p.Converse(t, "init", "spnego", "HTTP@web.partner.test", "deleg"), partner.Keytab(t, "service"), false, service.AcceptPACWithoutLogonInfo(tc.have))
				if tc.expected != "" {
					assert.ErrorContains(t, actual.Err, tc.expected)

					return
				}

				require.NoError(t, actual.Err)
				assert.Equal(t, "user", actual.Creds.UserName())
				assert.Equal(t, suite.Realm, actual.Creds.Realm())
				assert.Empty(t, actual.Creds.GetADCredentials().GroupMembershipSIDs)

				_, ok := actual.Creds.DelegatedCredentials()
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
				partner.Exec(t, "", "env", "KRB5_KDC_PROFILE=/var/krb5/kdc.conf", "kadmin.local", "-q", "modprinc "+tc.have+" krbtgt/INTEROP.TEST")

				_, _, err := loginAcross(t, p, partner, "partner", partnerRealm).GetServiceTicket(suite.ServicePrincipal)
				assert.ErrorContains(t, err, tc.expected)
			})
		}
	})
}

// MS-PAC Section 2.5 and MS-KILE Section 3.3.5.7.3.
func TestDomainTrust(t *testing.T) {
	p := suite.Start(t, implementation)
	partner := suite.Start(t, implementation, "-e", "REALM="+partnerRealm)

	p.Exec(t, "", "trust", partnerRealm, partner.IP, suite.Docker(t, "exec", partner.ID, "trust"))
	partner.Exec(t, "", "trust", suite.Realm, p.IP, suite.Docker(t, "exec", p.ID, "trust"))

	for _, d := range []*suite.Peer{p, partner} {
		d.Exec(t, "", "samba-tool", "group", "add", "staff")
		d.Exec(t, "", "samba-tool", "group", "addmembers", "staff", "user")
		d.Exec(t, "", "samba-tool", "group", "add", "visitors", "--group-scope=Domain")
	}

	testCases := []struct {
		name    string
		home    *suite.Peer
		away    *suite.Peer
		realm   string
		domain  string
		service string
		host    string
	}{
		{name: "Outgoing", home: p, away: partner, realm: suite.Realm, domain: "INTEROP", service: partnerService, host: "HTTP@web.partner.test"},
		{name: "Incoming", home: partner, away: p, realm: partnerRealm, domain: "PARTNER", service: suite.ServicePrincipal, host: suite.Hostname},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			user := sid(t, tc.home, "user", "user")
			staff := sid(t, tc.home, "group", "staff")
			visitors := sid(t, tc.away, "group", "visitors")

			tc.away.Exec(t, "", "samba-tool", "group", "addmembers", "visitors", user)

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

			for _, etype := range []string{suite.AES256, suite.AES128} {
				t.Run("Initiator/"+etype, func(t *testing.T) {
					cl := loginAcross(t, p, partner, "user", tc.realm, suite.Only(etype))
					assert.Equal(t, "user@"+tc.realm+"||hello", greet(t, tc.away, cl, tc.service))
				})
			}

			t.Run("Delegation", func(t *testing.T) {
				cl := loginAcross(t, p, partner, "user", tc.realm, "forwardable = true")
				assert.Equal(t, "user@"+tc.realm+"|delegated|hello", greet(t, tc.away, cl, tc.service, spnego.Delegation()))
			})

			t.Run("Acceptor", func(t *testing.T) {
				tc.home.Exec(t, "Passw0rd-user\n", "kinit", "-f", "user")

				actual := suite.AcceptFrom(t, tc.home.Converse(t, "init", "spnego", tc.host, "deleg"), tc.away.Keytab(t, "service"), false)
				require.NoError(t, actual.Err)
				verify(t, actual.Creds)

				_, ok := actual.Creds.DelegatedCredentials()
				assert.True(t, ok)
			})

			t.Run("BothSides", func(t *testing.T) {
				token, err := spnego.SPNEGOClient(loginAcross(t, p, partner, "user", tc.realm), tc.service).InitSecContext()
				require.NoError(t, err)

				ok, ctx, status := spnego.SPNEGOService(tc.away.Keytab(t, "service")).AcceptSecContext(token)
				require.True(t, ok, status)

				verify(t, ctx.Value(spnego.CTXKey).(*credentials.Credentials))
			})
		})
	}
}

func loginAcross(t *testing.T, p *suite.Peer, partner *suite.Peer, user, userRealm string, settings ...string) *client.Client {
	t.Helper()

	cfg := p.Config(t, settings...)
	cfg.Realms = append(cfg.Realms, config.Realm{Realm: partnerRealm, KDC: []string{partner.IP + ":88"}})

	cl := client.NewWithPassword(user, userRealm, "Passw0rd-"+user, cfg)
	t.Cleanup(cl.Destroy)
	require.NoError(t, cl.Login())

	return cl
}

func greet(t *testing.T, p *suite.Peer, cl *client.Client, service string, opts ...spnego.KRB5TokenOption) string {
	t.Helper()

	c := p.Converse(t, "accept")
	s := spnego.SPNEGOClient(cl, service, append(opts, suite.Mutual)...)

	token, err := s.InitSecContext()
	require.NoError(t, err)

	b, err := token.Marshal()
	require.NoError(t, err)

	c.Put(t, b)
	require.NoError(t, s.VerifyMutual(c.Get(t)))

	session, err := s.NewSecurityLayerSession(gssapi.SecurityLayerConfidentiality, 0)
	require.NoError(t, err)

	return c.Exchange(t, session)
}

func sid(t *testing.T, p *suite.Peer, kind, name string) string {
	t.Helper()

	_, sid, ok := strings.Cut(suite.Docker(t, "exec", p.ID, "samba-tool", kind, "show", name, "--attributes=objectSid"), "objectSid: ")
	require.True(t, ok)

	return strings.TrimSpace(sid)
}
