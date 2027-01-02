// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

//nolint:goconst // These are tests, although other packages run them.
package suite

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

func testLogin(t *testing.T, p *Peer) {
	for _, etype := range p.ETypes {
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
				cfg := p.Config(t, Only(etype), tc.settings)

				cl := client.NewWithPassword(tc.user, Realm, "Passw0rd-"+tc.user, cfg)
				if tc.keytab {
					cl = client.NewWithKeytab(tc.user, Realm, p.Keytab(t, "user"), cfg)
				}

				defer cl.Destroy()

				require.NoError(t, cl.Login())

				_, _, err := cl.GetServiceTicket(ServicePrincipal)
				require.NoError(t, err)
			})
		}
	}
}

// RFC 6806 Section 6.
func testAlias(t *testing.T, p *Peer) {
	cl := p.Login(t, "alias", "Passw0rd-user", "canonicalize = true")

	cname, crealm := cl.Principal()
	assert.Equal(t, "user", cname.PrincipalNameString())
	assert.Equal(t, Realm, crealm)

	_, _, err := cl.GetServiceTicket(ServicePrincipal)
	assert.NoError(t, err)
}

// RFC 3244 Section 2.
func testPassword(t *testing.T, p *Peer) {
	tcp := "udp_preference_limit = 1"
	if p.PasswordOverUDP {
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
			cl := client.NewWithPassword(tc.user, Realm, tc.have, p.Config(t, tc.settings))
			defer cl.Destroy()

			ok, err := cl.ChangePasswd(tc.new)
			require.NoError(t, err)
			require.True(t, ok)

			p.Login(t, tc.user, tc.new)
		})
	}

	t.Run("SetAsAdministrator", func(t *testing.T) {
		admin := "admin"
		if p.PAC {
			admin = "Administrator"
		}

		cl := p.Login(t, admin, "Passw0rd-admin")

		ok, err := cl.SetPasswd(types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "chuser"), Realm, "Passw0rd-fourth")
		require.NoError(t, err)
		require.True(t, ok)

		p.Login(t, "chuser", "Passw0rd-fourth")
	})
}

func testInitiator(t *testing.T, p *Peer) {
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
				if p.LimitsETypes {
					p.SetEType(t, etype)
				}

				cl := p.Login(t, "user", "Passw0rd-user", Only(etype), "forwardable = true")
				expected := tc.expected

				switch {
				case p.WithoutMessages:
					expected = strings.TrimSuffix(expected, "|hello")
				case p.Reports != "":
					expected = p.Reports
				case p.IgnoresDelegation:
					expected = "user@INTEROP.TEST||hello"
				}

				assert.Equal(t, expected, p.initiate(t, cl, tc.have...))
			})
		}
	}
}

// RFC 4757 Section 7.3.
func testInitiatorWithoutMutualAuthentication(t *testing.T, p *Peer) {
	if p.LimitsETypes {
		p.SetEType(t, RC4)
	}

	have := gssapi.AllowSharedKeystream()
	if p.StartsAtZero {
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
			c := p.Converse(t, "accept")
			s := spnego.SPNEGOClient(p.Login(t, "user", "Passw0rd-user", Only(RC4)), ServicePrincipal, p.Initiator...)

			token, err := s.InitSecContext()
			require.NoError(t, err)

			b, err := token.Marshal()
			require.NoError(t, err)

			c.Put(t, b)
			c.Get(t)

			session, err := s.NewSecurityLayerSession(gssapi.SecurityLayerConfidentiality, 0, tc.have...)
			require.ErrorIs(t, err, tc.expected)

			if tc.expected != nil {
				return
			}

			assert.Equal(t, "user@INTEROP.TEST||hello", c.Exchange(t, session))
		})
	}
}

func testAcceptor(t *testing.T, p *Peer) {
	for _, etype := range p.messageETypes() {
		testCases := []struct {
			name string
			have []string
		}{
			{name: "Kerberos", have: []string{"init", "krb5", Hostname}},
			{name: "SPNEGO", have: []string{"init", "spnego", Hostname}},
			{name: "Delegation", have: []string{"init", "krb5", Hostname, "deleg"}},
		}

		for _, tc := range testCases {
			if len(tc.have) > 3 && p.WithoutDelegation {
				continue
			}

			t.Run(etype+"/"+tc.name, func(t *testing.T) {
				creds := p.accept(t, etype, tc.have)
				assert.Equal(t, "user", creds.UserName())
				assert.Equal(t, Realm, creds.Realm())

				cc, ok := creds.DelegatedCredentials()
				require.Equal(t, len(tc.have) > 3, ok)

				if ok {
					cl, err := client.NewFromCCache(cc, p.Config(t))
					require.NoError(t, err)

					_, _, err = cl.GetServiceTicket(ServicePrincipal)
					assert.NoError(t, err)
				}

				if p.PAC {
					assert.Equal(t, "user", creds.GetADCredentials().EffectiveName)
				}
			})
		}
	}
}

func testCredentialCache(t *testing.T, p *Peer) {
	t.Run("Read", func(t *testing.T) {
		p.Exec(t, "Passw0rd-user\n", "sh", "-c", "kinit -c FILE:/var/krb5/cc user || kinit.heimdal -c FILE:/var/krb5/cc --password-file=STDIN user")

		cc := new(credentials.CCache)
		require.NoError(t, cc.Unmarshal(p.File(t, "cc")))

		cl, err := client.NewFromCCache(cc, p.Config(t))
		require.NoError(t, err)

		_, _, err = cl.GetServiceTicket(ServicePrincipal)
		assert.NoError(t, err)
	})
}

// MS-SFU Sections 3.1.5.1.1 and 3.1.5.2.1.
func testServiceForUser(t *testing.T, p *Peer) {
	cl := client.NewWithKeytab(ServicePrincipal, Realm, p.Keytab(t, "service"), p.Config(t, "forwardable = true"), p.Settings...)
	if p.PAC {
		cl = p.Login(t, "web", "Passw0rd-web", "forwardable = true")
	}

	defer cl.Destroy()

	require.NoError(t, cl.Login())

	user := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "plain")

	if !p.S4U2Proxy {
		_, _, err := cl.S4U2Self(user, Realm)
		require.NoError(t, err)

		return
	}

	imp, err := cl.Impersonate(user, Realm, proxied)
	require.NoError(t, err)
	assert.Equal(t, "plain", imp.CName.PrincipalNameString())
}

// RFC 4120 Section 2.7.
func testTransitedRealms(t *testing.T, p *Peer) {
	cfg := p.Config(t, "", "[capaths]\n FAR.TEST = {\n  INTEROP.TEST = HUB.TEST\n }")

	cl := client.NewWithPassword("far", "FAR.TEST", "Passw0rd-far", cfg, p.Settings...)
	defer cl.Destroy()

	require.NoError(t, cl.Login())

	hub, hubKey, err := cl.GetServiceTicket("krbtgt/HUB.TEST")
	require.NoError(t, err)

	_, next, err := cl.TGSREQGenerateAndExchange(types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "krbtgt/INTEROP.TEST"), "HUB.TEST", hub, hubKey, false)
	require.NoError(t, err)

	_, rep, err := cl.TGSREQGenerateAndExchange(types.NewServicePrincipalName(ServicePrincipal), Realm, next.Ticket, next.DecryptedEncPart.Key, false)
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

			ok, _, err := service.VerifyAPREQ(&req, service.NewSettings(p.Keytab(t, "service"), append(tc.have, service.AcceptPACWithoutLogonInfo(true))...))
			if tc.expected != "" {
				assert.ErrorContains(t, err, tc.expected)

				return
			}

			require.NoError(t, err)
			assert.True(t, ok)
		})
	}
}

// Run runs the tests that the implementations share. Each has a container of its own, as some of them change passwords or
// keytabs, and those which test what the implementation doesn't have are left out.
func Run(t *testing.T, i Implementation) {
	t.Helper()

	if testing.Short() {
		t.Skip("needs Docker, which is not used with -short")
	}

	testCases := []struct {
		name string
		can  bool
		run  func(t *testing.T, p *Peer)
	}{
		{name: "Login", can: i.KDC, run: testLogin},
		{name: "FASTLogin", can: i.FAST, run: testFASTLogin},
		{name: "FASTRefusals", can: i.FAST, run: testFASTRefusals},
		{name: "FASTTicketGrantingTicket", can: i.FAST, run: withFAST(testTicketGrantingTicket)},
		{name: "FASTUserToUser", can: i.FAST, run: withFAST(testUserToUser)},
		{name: "FASTUnknownService", can: i.FAST, run: withFAST(testFASTUnknownService)},
		{name: "FASTServiceForUser", can: i.FAST && i.S4U2Self, run: withFAST(testServiceForUser)},
		{name: "FASTTransitedRealms", can: i.FAST && i.Transited, run: testFASTTransitedRealms},
		{name: "WithoutFAST", can: i.KDC && !i.FAST, run: testWithoutFAST},
		{name: "SPAKELogin", can: i.SPAKE, run: testSPAKELogin},
		{name: "SPAKERefusals", can: i.SPAKE, run: testSPAKERefusals},
		{name: "PKINIT", can: i.PKINIT, run: testPKINIT},
		{name: "PKINITRefusals", can: i.PKINIT, run: testPKINITRefusals},
		{name: "FASTPKINIT", can: i.PKINIT && i.FAST, run: withFAST(testPKINIT)},
		{name: "AnonymousPKINIT", can: i.AnonymousPKINIT, run: testAnonymousPKINIT},
		{name: "Alias", can: i.Aliases, run: testAlias},
		{name: "Password", can: i.Passwords, run: testPassword},
		{name: "Initiator", can: !i.Application && !i.WithoutAcceptor, run: testInitiator},
		{name: "InitiatorWithoutMutualAuthentication", can: !i.WithoutMessages && !i.WithoutLegacyMessages && !i.WithoutAcceptor, run: testInitiatorWithoutMutualAuthentication},
		{name: "Acceptor", can: !i.Application, run: testAcceptor},
		{name: "CredentialCache", can: i.CCache, run: testCredentialCache},
		{name: "ServiceForUser", can: i.S4U2Self, run: testServiceForUser},
		{name: "TransitedRealms", can: i.Transited, run: testTransitedRealms},
		{name: "WebClient", can: i.WebClient, run: testWebClient},
		{name: "WebServer", can: i.WebServer, run: testWebServer},
		{name: "Refusals", can: i.KDC, run: testRefusals},
		{name: "TicketGrantingTicket", can: i.KDC, run: testTicketGrantingTicket},
		{name: "UserToUser", can: i.KDC, run: testUserToUser},
		{name: "BasicAuthentication", can: i.KDC, run: testBasicAuthentication},
		{name: "WrittenFiles", can: !i.Application, run: testWrittenFiles},
		{name: "Messages", can: !i.WithoutMessages, run: testMessages},
		{name: "ReplayedMessage", can: !i.WithoutMessages, run: testReplayedMessage},
		{name: "MessageIntegrityCodes", can: !i.WithoutMessages && !i.WithoutMICs, run: testMessageIntegrityCodes},
		{name: "Subkeys", can: !i.Application, run: testSubkeys},
		{name: "MechListMIC", can: i.MechListMIC, run: testMechListMIC},
		{name: "ChannelBinding", can: !i.WithoutChannelBinding, run: testChannelBinding},
	}

	for _, tc := range testCases {
		if !tc.can {
			continue
		}

		t.Run(tc.name, func(t *testing.T) {
			tc.run(t, Start(t, i))
		})
	}
}

// Only returns the settings for a single encryption type.
func Only(etype string) string {
	return fmt.Sprintf("default_tkt_enctypes = %[1]s\n default_tgs_enctypes = %[1]s\n permitted_enctypes = %[1]s", etype)
}

// Keytab returns a keytab of the container, such as that of service.
func (p *Peer) Keytab(t *testing.T, name string) *keytab.Keytab {
	t.Helper()

	kt := keytab.New()
	require.NoError(t, kt.Unmarshal(p.File(t, name+".keytab")))

	return kt
}

// Login returns a client that has logged in with the password.
func (p *Peer) Login(t *testing.T, user, password string, settings ...string) *client.Client {
	t.Helper()

	cl := client.NewWithPassword(user, Realm, password, p.Config(t, settings...), p.Settings...)
	t.Cleanup(cl.Destroy)
	require.NoError(t, cl.Login())

	return cl
}

// File returns a file of /var/krb5 in the container.
func (p *Peer) File(t *testing.T, name string) []byte {
	t.Helper()

	dir := t.TempDir()
	path := filepath.Join(dir, strings.ReplaceAll(name, "/", "_"))
	Docker(t, "cp", "-q", p.ID+":/var/krb5/"+name, path)

	b, err := os.ReadFile(path)
	require.NoError(t, err)

	return b
}
