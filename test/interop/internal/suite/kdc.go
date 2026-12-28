// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

//nolint:goconst // These are tests, although other packages run them.
package suite

import (
	"encoding/base64"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/client"
	"github.com/go-krb5/krb5/credentials"
	"github.com/go-krb5/krb5/iana/flags"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/service"
	"github.com/go-krb5/krb5/types"
)

// RFC 4120 Sections 3.1.3 and 3.3.3.
func testRefusals(t *testing.T, p *Peer) {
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
		if tc.user == "expired" && !p.Passwords {
			continue
		}

		t.Run(tc.name, func(t *testing.T) {
			cl := client.NewWithPassword(tc.user, Realm, tc.password, p.Config(t))
			defer cl.Destroy()

			expected := tc.expected
			if tc.name == "WrongPassword" && p.Refusal != "" {
				expected = p.Refusal
			}

			assert.ErrorContains(t, cl.Login(), expected)
		})
	}

	t.Run("UnknownService", func(t *testing.T) {
		_, _, err := p.Login(t, "user", "Passw0rd-user").GetServiceTicket("HTTP/nowhere.interop.test")
		assert.ErrorContains(t, err, "KDC_ERR_S_PRINCIPAL_UNKNOWN")
	})
}

// RFC 4120 Sections 2.3, 2.6 and 3.3.
func testTicketGrantingTicket(t *testing.T, p *Peer) {
	cl := p.Login(t, "user", "Passw0rd-user", "renew_lifetime = 2d", "forwardable = true")
	tgt := p.tgt(t, cl)

	t.Run("Renewed", func(t *testing.T) {
		if p.ChangesRenewal {
			time.Sleep(1100 * time.Millisecond)
		}

		_, rep, err := cl.TGSREQGenerateAndExchange(tgt.Ticket.SName, Realm, tgt.Ticket, tgt.DecryptedEncPart.Key, true)
		require.NoError(t, err)
		assert.Equal(t, !p.ChangesRenewal, tgt.DecryptedEncPart.RenewTill.Equal(rep.DecryptedEncPart.RenewTill))
		assert.Equal(t, !p.ChangesRenewal, tgt.DecryptedEncPart.AuthTime.Equal(rep.DecryptedEncPart.AuthTime))

		_, _, err = cl.TGSREQGenerateAndExchange(types.NewServicePrincipalName(ServicePrincipal), Realm, rep.Ticket, rep.DecryptedEncPart.Key, false)
		assert.NoError(t, err)
	})

	t.Run("Forwarded", func(t *testing.T) {
		_, key, err := cl.GetServiceTicket(ServicePrincipal)
		require.NoError(t, err)

		tkt, dep, err := cl.ForwardedTGT(types.NewServicePrincipalName(ServicePrincipal), key)
		require.NoError(t, err)
		assert.Equal(t, !p.WithoutForwarded, types.IsFlagSet(&dep.Flags, flags.Forwarded))

		cached, _, _ := cl.GetCachedTicket("krbtgt/" + Realm)
		assert.NotEqual(t, tkt.EncPart.Cipher, cached.EncPart.Cipher)

		_, _, err = cl.TGSREQGenerateAndExchange(types.NewServicePrincipalName(ServicePrincipal), Realm, tkt, dep.Key, false)
		assert.NoError(t, err)
	})
}

// RFC 4120 Section 3.7.
func testUserToUser(t *testing.T, p *Peer) {
	cl := p.Login(t, "user", "Passw0rd-user")
	have := p.tgt(t, cl)
	verifier := p.tgt(t, p.Login(t, "plain", "Passw0rd-plain"))

	cname, _ := cl.Principal()

	req, err := messages.NewUser2UserTGSReq(cname, Realm, cl.Config, have.Ticket, have.DecryptedEncPart.Key, types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "plain"), false, verifier.Ticket)
	require.NoError(t, err)

	_, rep, err := cl.TGSExchange(req, Realm, have.Ticket, have.DecryptedEncPart.Key, 0)
	if err == nil {
		err = rep.Ticket.Decrypt(verifier.DecryptedEncPart.Key)
	}

	if p.WithoutUserToUser {
		assert.Error(t, err)

		return
	}

	require.NoError(t, err)
	assert.Equal(t, "user", rep.Ticket.DecryptedEncPart.CName.PrincipalNameString())
}

// RFC 7617 Section 2.
func testBasicAuthentication(t *testing.T, p *Peer) {
	testCases := []struct {
		name     string
		have     string
		expected bool
	}{
		{name: "Password", have: "user@INTEROP.TEST:Passw0rd-user", expected: true},
		{name: "WrongPassword", have: "user@INTEROP.TEST:Passw0rd-wrong"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			settings := service.NewSettings(p.Keytab(t, "service"), service.SName(ServicePrincipal), service.AcceptPACWithoutLogonInfo(!p.PAC))
			a := service.NewKRB5BasicAuthenticator(base64.StdEncoding.EncodeToString([]byte(tc.have)), p.Config(t), settings, client.NewSettings())

			id, ok, err := a.Authenticate()
			require.Equal(t, tc.expected, ok, err)

			if tc.expected {
				assert.Equal(t, "user", id.UserName())
			}
		})
	}
}

func testWrittenFiles(t *testing.T, p *Peer) {
	t.Run("Keytab", func(t *testing.T) {
		p.skipWithoutAcceptor(t)

		b, err := p.Keytab(t, "service").Marshal()
		require.NoError(t, err)

		p.Exec(t, string(b), "sh", "-c", "cat > /var/krb5/service.keytab && cp /var/krb5/service.keytab /etc/krb5.keytab")

		_, _ = p.InitiateContext(t, p.Login(t, "user", "Passw0rd-user"), []string{"accept"}, Mutual)
	})

	t.Run("CredentialCache", func(t *testing.T) {
		if p.WithoutCache {
			t.Skip("The peer only takes the credentials of a keytab")
		}

		cl := p.Login(t, "user", "Passw0rd-user", "forwardable = true")
		tgt := p.tgt(t, cl)
		ticket, err := tgt.Ticket.Marshal()
		require.NoError(t, err)

		cname, crealm := cl.Principal()
		dep := tgt.DecryptedEncPart

		cc := credentials.NewV4CCache()
		cc.SetDefaultPrincipal(credentials.NewPrincipal(cname, crealm))
		cc.AddCredential(&credentials.Credential{
			Client: credentials.NewPrincipal(cname, crealm), Server: credentials.NewPrincipal(dep.SName, dep.SRealm), Key: dep.Key,
			AuthTime: dep.AuthTime, StartTime: dep.StartTime, EndTime: dep.EndTime, RenewTill: dep.RenewTill, TicketFlags: dep.Flags, Ticket: ticket,
		})

		b, err := cc.Marshal()
		require.NoError(t, err)

		p.Exec(t, string(b), "sh", "-c", "cat > /tmp/krb5cc_0 && chmod 600 /tmp/krb5cc_0")

		a := p.acceptContext(t, []string{"init", "krb5", Hostname})
		require.NoError(t, a.Err)
		assert.Equal(t, "user", a.Creds.UserName())
	})
}

func (p *Peer) tgt(t *testing.T, cl *client.Client) messages.ASRep {
	t.Helper()

	cname, crealm := cl.Principal()

	req, err := messages.NewASReqForTGT(crealm, cl.Config, cname)
	require.NoError(t, err)

	rep, err := cl.ASExchange(crealm, req, 0)
	require.NoError(t, err)

	return rep
}
