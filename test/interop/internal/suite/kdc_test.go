// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package interop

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
func TestRefusals(t *testing.T) {
	forEach(t, func(i implementation) bool { return i.kdc }, func(t *testing.T, p *peer) {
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
			if tc.user == "expired" && !p.passwords {
				continue
			}

			t.Run(tc.name, func(t *testing.T) {
				cl := client.NewWithPassword(tc.user, realm, tc.password, p.config(t))
				defer cl.Destroy()

				expected := tc.expected
				if tc.name == "WrongPassword" && p.refusal != "" {
					expected = p.refusal
				}

				assert.ErrorContains(t, cl.Login(), expected)
			})
		}

		t.Run("UnknownService", func(t *testing.T) {
			_, _, err := p.login(t, "user", "Passw0rd-user").GetServiceTicket("HTTP/nowhere.interop.test")
			assert.ErrorContains(t, err, "KDC_ERR_S_PRINCIPAL_UNKNOWN")
		})
	})
}

// RFC 4120 Sections 2.3, 2.6 and 3.3.
func TestTicketGrantingTicket(t *testing.T) {
	forEach(t, func(i implementation) bool { return i.kdc }, func(t *testing.T, p *peer) {
		cl := p.login(t, "user", "Passw0rd-user", "renew_lifetime = 2d", "forwardable = true")
		tgt := p.tgt(t, cl)

		t.Run("Renewed", func(t *testing.T) {
			if p.changesRenewal {
				time.Sleep(1100 * time.Millisecond)
			}

			_, rep, err := cl.TGSREQGenerateAndExchange(tgt.Ticket.SName, realm, tgt.Ticket, tgt.DecryptedEncPart.Key, true)
			require.NoError(t, err)
			assert.Equal(t, !p.changesRenewal, tgt.DecryptedEncPart.RenewTill.Equal(rep.DecryptedEncPart.RenewTill))
			assert.Equal(t, !p.changesRenewal, tgt.DecryptedEncPart.AuthTime.Equal(rep.DecryptedEncPart.AuthTime))

			_, _, err = cl.TGSREQGenerateAndExchange(types.NewServicePrincipalName(servicePrincipal), realm, rep.Ticket, rep.DecryptedEncPart.Key, false)
			assert.NoError(t, err)
		})

		t.Run("Forwarded", func(t *testing.T) {
			_, key, err := cl.GetServiceTicket(servicePrincipal)
			require.NoError(t, err)

			tkt, dep, err := cl.ForwardedTGT(types.NewServicePrincipalName(servicePrincipal), key)
			require.NoError(t, err)
			assert.Equal(t, !p.withoutForwarded, types.IsFlagSet(&dep.Flags, flags.Forwarded))

			_, _, err = cl.TGSREQGenerateAndExchange(types.NewServicePrincipalName(servicePrincipal), realm, tkt, dep.Key, false)
			assert.NoError(t, err)
		})
	})
}

// RFC 4120 Section 3.7.
func TestUserToUser(t *testing.T) {
	forEach(t, func(i implementation) bool { return i.kdc }, func(t *testing.T, p *peer) {
		cl := p.login(t, "user", "Passw0rd-user")
		have := p.tgt(t, cl)
		verifier := p.tgt(t, p.login(t, "plain", "Passw0rd-plain"))

		cname, _ := cl.Principal()

		req, err := messages.NewUser2UserTGSReq(cname, realm, cl.Config, have.Ticket, have.DecryptedEncPart.Key, types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "plain"), false, verifier.Ticket)
		require.NoError(t, err)

		_, rep, err := cl.TGSExchange(req, realm, have.Ticket, have.DecryptedEncPart.Key, 0)
		if err == nil {
			err = rep.Ticket.Decrypt(verifier.DecryptedEncPart.Key)
		}

		if p.withoutUserToUser {
			assert.Error(t, err)

			return
		}

		require.NoError(t, err)
		assert.Equal(t, "user", rep.Ticket.DecryptedEncPart.CName.PrincipalNameString())
	})
}

// RFC 7617 Section 2.
func TestBasicAuthentication(t *testing.T) {
	forEach(t, func(i implementation) bool { return i.kdc }, func(t *testing.T, p *peer) {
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
				settings := service.NewSettings(p.keytab(t, "service"), service.SName(servicePrincipal), service.AcceptPACWithoutLogonInfo(!p.pac))
				a := service.NewKRB5BasicAuthenticator(base64.StdEncoding.EncodeToString([]byte(tc.have)), p.config(t), settings, client.NewSettings())

				id, ok, err := a.Authenticate()
				require.Equal(t, tc.expected, ok, err)

				if tc.expected {
					assert.Equal(t, "user", id.UserName())
				}
			})
		}
	})
}

func TestWrittenFiles(t *testing.T) {
	forEach(t, nil, func(t *testing.T, p *peer) {
		t.Run("Keytab", func(t *testing.T) {
			p.skipWithoutAcceptor(t)

			b, err := p.keytab(t, "service").Marshal()
			require.NoError(t, err)

			p.exec(t, string(b), "sh", "-c", "cat > /var/krb5/service.keytab && cp /var/krb5/service.keytab /etc/krb5.keytab")

			_, _ = p.initiateContext(t, p.login(t, "user", "Passw0rd-user"), []string{"accept"}, spnegoMutual)
		})

		t.Run("CredentialCache", func(t *testing.T) {
			if p.withoutCache {
				t.Skip("The peer only takes the credentials of a keytab")
			}

			cl := p.login(t, "user", "Passw0rd-user", "forwardable = true")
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

			p.exec(t, string(b), "sh", "-c", "cat > /tmp/krb5cc_0 && chmod 600 /tmp/krb5cc_0")

			a := p.acceptContext(t, []string{"init", "krb5", hostname})
			require.NoError(t, a.err)
			assert.Equal(t, "user", a.creds.UserName())
		})
	})
}

func (p *peer) tgt(t *testing.T, cl *client.Client) messages.ASRep {
	t.Helper()

	cname, crealm := cl.Principal()

	req, err := messages.NewASReqForTGT(crealm, cl.Config, cname)
	require.NoError(t, err)

	rep, err := cl.ASExchange(crealm, req, 0)
	require.NoError(t, err)

	return rep
}
