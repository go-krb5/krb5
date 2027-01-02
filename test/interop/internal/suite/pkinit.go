// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

//nolint:goconst // These are tests, although other packages run them.
package suite

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/client"
	"github.com/go-krb5/krb5/credentials"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/service"
	"github.com/go-krb5/krb5/types"
)

// RFC 4556 and RFC 5349.
func testPKINIT(t *testing.T, p *Peer) {
	for _, etype := range p.ETypes {
		t.Run(etype, func(t *testing.T) {
			cl := p.certified(t, "user", "user", []string{Only(etype)})
			require.NoError(t, cl.Login())
			require.NoError(t, cl.Login())

			_, _, err := cl.GetServiceTicket(ServicePrincipal)
			require.NoError(t, err)
		})
	}

	testCases := []struct {
		name string
		cert string
		have []func(*client.Settings)
		can  bool
	}{
		{name: "EllipticCurveCertificate", cert: "user-ec", can: p.PKINITCurves},
		{name: "MODP2048", have: groups(client.PKINITGroupMODP2048), can: true},
		{name: "MODP4096", have: groups(client.PKINITGroupMODP4096), can: p.PKINITGroups},
		{name: "P256", have: groups(client.PKINITGroupP256), can: p.PKINITCurves},
		{name: "P384", have: groups(client.PKINITGroupP384), can: p.PKINITCurves},
		{name: "P521", have: groups(client.PKINITGroupP521), can: p.PKINITCurves},
		{name: "GroupOfTheKDC", have: groups(client.PKINITGroupMODP1024, client.PKINITGroupMODP2048), can: p.PKINITGroups},
		{name: "KeyDerivation", have: []func(*client.Settings){client.RequirePKINITKeyDerivation(true)}, can: p.PKINITKeyDerivation},
	}

	for _, tc := range testCases {
		if !tc.can {
			continue
		}

		t.Run(tc.name, func(t *testing.T) {
			cert := tc.cert
			if cert == "" {
				cert = "user"
			}

			cl := p.certified(t, "user", cert, nil, tc.have...)
			require.NoError(t, cl.Login())

			_, _, err := cl.GetServiceTicket(ServicePrincipal)
			require.NoError(t, err)
		})
	}

	t.Run("OverTCPAndUDP", func(t *testing.T) {
		require.NoError(t, p.certified(t, "user", "user", []string{"udp_preference_limit = 1"}).Login())
		require.NoError(t, p.certified(t, "user", "user", []string{"udp_preference_limit = 8192"}).Login())
	})
}

// RFC 4556 Sections 3.2.2 and 3.2.4.
func testPKINITRefusals(t *testing.T, p *Peer) {
	t.Run("UntrustedClient", func(t *testing.T) {
		err := p.certified(t, "user", "stranger", nil).Login()
		require.Error(t, err)
		assert.NotErrorIs(t, err, client.ErrUntrustedKDC)
		assert.ErrorContains(t, err, "kerberos error response from KDC")
	})

	t.Run("OtherUser", func(t *testing.T) {
		assert.ErrorContains(t, p.certified(t, "plain", "user", nil).Login(), "kerberos error response from KDC")
	})

	t.Run("UntrustedKDC", func(t *testing.T) {
		cl, err := client.NewWithCertificate("user", Realm, p.certificate(t, "user"), p.anchors(t, "other"), p.Config(t))
		require.NoError(t, err)

		defer cl.Destroy()

		assert.ErrorIs(t, cl.Login(), client.ErrUntrustedKDC)
	})

	t.Run("RevokedKDC", func(t *testing.T) {
		errRevoked := errors.New("the certificate was revoked")

		cl := p.certified(t, "user", "user", nil, client.VerifyPKINITCertificate(func(chains [][]*x509.Certificate) error {
			if assert.NotEmpty(t, chains) {
				assert.Len(t, chains[0], 2)
			}

			return errRevoked
		}))
		assert.ErrorIs(t, cl.Login(), errRevoked)
	})
}

// RFC 8062 Sections 4.1.1 and 7, and RFC 6113 Section 5.4.1.1.
func testAnonymousPKINIT(t *testing.T, p *Peer) {
	for _, etype := range p.ETypes {
		t.Run(etype, func(t *testing.T) {
			host := p.anonymous(t, "ca", Only(etype))
			require.NoError(t, host.Login())
			require.NoError(t, host.Login())

			name, realm := host.Principal()
			assert.Equal(t, types.AnonymousPrincipalName(), name)
			assert.Equal(t, types.AnonymousRealm, realm)

			_, _, err := host.GetServiceTicket(ServicePrincipal)
			require.NoError(t, err)

			// Its KDC refuses such a request.
			if !p.FAST || p.NonconformingFAST && etype == DES3 {
				return
			}

			cl := client.NewWithPassword("user", Realm, "Passw0rd-user", p.Config(t, Only(etype)), client.FASTArmor(host), client.AcceptNonconformingFAST(p.NonconformingFAST))
			defer cl.Destroy()

			require.NoError(t, cl.Login())

			_, _, err = cl.GetServiceTicket(ServicePrincipal)
			require.NoError(t, err)
		})
	}

	// RFC 8062 Sections 4.1 and 8.
	t.Run("CredentialCache", func(t *testing.T) {
		p.Exec(t, "", "sh", "-c", `if command -v kinit.heimdal; then
			kinit.heimdal -c FILE:/var/krb5/anonymous-cc --anonymous --x509-anchors=FILE:/var/krb5/pki/ca.pem @INTEROP.TEST
		else
			kinit -c FILE:/var/krb5/anonymous-cc -n -X X509_anchors=FILE:/var/krb5/pki/ca.pem @INTEROP.TEST
		fi`)

		cc := new(credentials.CCache)
		require.NoError(t, cc.Unmarshal(p.File(t, "anonymous-cc")))

		cl, err := client.NewFromCCache(cc, p.Config(t))
		require.NoError(t, err)

		defer cl.Destroy()

		name, realm := cl.Principal()
		assert.Equal(t, types.AnonymousPrincipalName(), name)
		assert.Equal(t, types.AnonymousRealm, realm)

		for _, refuse := range []bool{false, true} {
			tkt, key, err := cl.GetServiceTicket(ServicePrincipal)
			require.NoError(t, err)

			auth, err := types.NewAuthenticator(realm, name)
			require.NoError(t, err)

			req, err := messages.NewAPReq(tkt, key, auth)
			require.NoError(t, err)

			ok, _, err := service.VerifyAPREQ(&req, service.NewSettings(p.Keytab(t, "service"), service.AcceptPACWithoutLogonInfo(true), service.RefuseAnonymous(refuse)))
			assert.Equal(t, !refuse, ok)

			if refuse {
				assert.ErrorContains(t, err, "anonymous clients are not accepted")
			} else {
				assert.NoError(t, err)
			}
		}

		if !p.FAST || p.NonconformingFAST {
			return
		}

		armored := client.NewWithPassword("user", Realm, "Passw0rd-user", p.Config(t), client.FASTArmor(cl))
		defer armored.Destroy()

		require.NoError(t, armored.Login())
	})

	t.Run("Canonicalize", func(t *testing.T) {
		require.NoError(t, p.anonymous(t, "ca", "canonicalize = true").Login())
	})

	t.Run("UntrustedKDC", func(t *testing.T) {
		assert.ErrorIs(t, p.anonymous(t, "other").Login(), client.ErrUntrustedKDC)
	})
}

func (p *Peer) anonymous(t *testing.T, anchors string, conf ...string) *client.Client {
	t.Helper()

	var settings []func(*client.Settings)
	if p.PAC {
		settings = append(settings, client.PKINITHosts("interop.test"))
	}

	cl, err := client.NewAnonymous(Realm, p.anchors(t, anchors), p.Config(t, conf...), settings...)
	require.NoError(t, err)
	t.Cleanup(cl.Destroy)

	return cl
}

func groups(g ...client.PKINITGroup) []func(*client.Settings) {
	return []func(*client.Settings){client.PKINITGroups(g...)}
}

func (p *Peer) certified(t *testing.T, user, cert string, conf []string, settings ...func(*client.Settings)) *client.Client {
	t.Helper()

	settings = append(settings, p.Settings...)
	if p.PAC {
		settings = append(settings, client.PKINITHosts("interop.test"))
	}

	cl, err := client.NewWithCertificate(user, Realm, p.certificate(t, cert), p.anchors(t, "ca"), p.Config(t, conf...), settings...)
	require.NoError(t, err)
	t.Cleanup(cl.Destroy)

	return cl
}

func (p *Peer) certificate(t *testing.T, name string) tls.Certificate {
	t.Helper()

	cert, err := tls.X509KeyPair(p.File(t, "pki/"+name+".pem"), p.File(t, "pki/"+name+".key"))
	require.NoError(t, err)

	return cert
}

func (p *Peer) anchors(t *testing.T, name string) *x509.CertPool {
	t.Helper()

	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(p.File(t, "pki/"+name+".pem")))

	return pool
}
