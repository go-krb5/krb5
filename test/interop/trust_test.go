// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package interop

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/client"
	"github.com/go-krb5/krb5/config"
	"github.com/go-krb5/krb5/gssapi"
	"github.com/go-krb5/krb5/iana/flags"
	"github.com/go-krb5/krb5/service"
	"github.com/go-krb5/krb5/spnego"
	"github.com/go-krb5/krb5/types"
)

func TestTrust(t *testing.T) {
	forEach(t, func(i implementation) bool { return i.trusts }, func(t *testing.T, p *peer) {
		partner := run(t, implementation{name: "mit"}, "--entrypoint", "/partner.sh")
		p.exec(t, "", "trust", partner.ip)

		const domain = "[domain_realm]\n .partner.test = PARTNER.TEST\n"

		login := func(t *testing.T, user, userRealm string, settings ...string) *client.Client {
			t.Helper()

			cfg := p.config(t, settings...)
			cfg.Realms = append(cfg.Realms, config.Realm{Realm: partnerRealm, KDC: []string{partner.ip + ":88"}})

			cl := client.NewWithPassword(user, userRealm, "Passw0rd-"+user, cfg)
			t.Cleanup(cl.Destroy)
			require.NoError(t, cl.Login())

			return cl
		}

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
					actual, _, err := login(t, "user", realm, tc.have...).GetServiceTicket(partnerService)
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
					cl := login(t, "user", realm, domain, "forwardable = true", only(tc.have))
					c := partner.converse(t, "accept")
					s := spnego.SPNEGOClient(cl, partnerService, append(tc.opts, spnegoMutual)...)

					token, err := s.InitSecContext()
					require.NoError(t, err)

					b, err := token.Marshal()
					require.NoError(t, err)

					c.put(t, b)
					require.NoError(t, s.VerifyMutual(c.get(t)))

					session, err := s.NewSecurityLayerSession(gssapi.SecurityLayerConfidentiality, 0)
					require.NoError(t, err)
					assert.Equal(t, tc.expected, c.exchange(t, session))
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

					_, _, err := login(t, "partner", partnerRealm).GetServiceTicket(servicePrincipal)
					assert.ErrorContains(t, err, tc.expected)
				})
			}
		})
	})
}
