// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package openldap

import (
	"bytes"
	"encoding/binary"
	"net"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/gssapi"
	"github.com/go-krb5/krb5/service"
	"github.com/go-krb5/krb5/spnego"

	"github.com/go-krb5/krb5/test/interop/internal/ldap"
	"github.com/go-krb5/krb5/test/interop/internal/suite"
)

// RFC 4752 Section 3.1 and RFC 4511 Section 4.2.
func TestLDAPServer(t *testing.T) {
	p := suite.Start(t, implementation)
	kt := p.Keytab(t, "service")

	dial := func(t *testing.T) *ldap.Conn {
		t.Helper()

		conn, err := new(net.Dialer).DialContext(t.Context(), "tcp", net.JoinHostPort(p.IP, "389"))
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.Close() })

		return &ldap.Conn{Conn: conn}
	}

	for _, etype := range suite.EveryEType {
		for _, layer := range []gssapi.SecurityLayer{gssapi.SecurityLayerNone, gssapi.SecurityLayerIntegrity, gssapi.SecurityLayerConfidentiality} {
			t.Run("GSSAPI/"+etype+"/"+layer.String(), func(t *testing.T) {
				c := dial(t)

				var code byte

				i := suite.InitiateToken(t, p.Login(t, "user", "Passw0rd-user", suite.Only(etype)), kt, ldap.ServicePrincipal, func(token []byte) (reply []byte) {
					code, reply = c.Bind(t, "GSSAPI", token)

					return reply
				})
				require.Equal(t, byte(ldap.SASLBindInProgress), code)

				code, offer := c.Bind(t, "GSSAPI", nil)
				require.Equal(t, byte(ldap.SASLBindInProgress), code)

				negotiation := i.Session(t, gssapi.SecurityLayerIntegrity, 0, 0)

				offer, err := negotiation.Unwrap(offer)
				require.NoError(t, err)
				require.Len(t, offer, 4)
				assert.NotZero(t, offer[0]&byte(layer))

				size := uint32(0xFFFF)
				if layer == gssapi.SecurityLayerNone {
					size = 0
				}

				choice, err := negotiation.Wrap(binary.BigEndian.AppendUint32(nil, uint32(layer)<<24|size))
				require.NoError(t, err)

				code, _ = c.Bind(t, "GSSAPI", choice)
				require.Zero(t, code)

				if layer != gssapi.SecurityLayerNone {
					c.Conn = gssapi.NewSecureConn(c.Conn, i.Session(t, layer, int(binary.BigEndian.Uint32(offer)&0xFFFFFF), 1))
				}

				use(t, c, "dn:uid=user,cn=interop.test,cn=gssapi,cn=auth")
			})
		}
	}

	for _, etype := range suite.EveryEType {
		t.Run("GSSSPNEGO/"+etype, func(t *testing.T) {
			c := dial(t)
			s := spnego.SPNEGOClient(p.Login(t, "user", "Passw0rd-user", suite.Only(etype)), ldap.ServicePrincipal, suite.Mutual)

			token, err := s.InitSecContext()
			require.NoError(t, err)

			b, err := token.Marshal()
			require.NoError(t, err)

			code, reply := c.Bind(t, "GSS-SPNEGO", b)
			require.Zero(t, code)
			require.NoError(t, s.VerifyMutual(reply))

			session, err := s.NewSecurityLayerSession(gssapi.SecurityLayerConfidentiality, 0x10000, gssapi.MaxReceiveBufferSize(0))
			require.NoError(t, err)

			c.Conn = gssapi.NewSecureConn(c.Conn, session)
			use(t, c, "dn:uid=user,cn=interop.test,cn=gss-spnego,cn=auth")
		})
	}
}

// RFC 4752 Section 3.2.
func TestLDAPClient(t *testing.T) {
	p := suite.Start(t, implementation)
	kt := p.Keytab(t, "service")

	testCases := []struct {
		name     string
		have     string
		expected gssapi.SecurityLayer
	}{
		{name: "None", have: "maxssf=0", expected: gssapi.SecurityLayerNone},
		{name: "Integrity", have: "minssf=1,maxssf=1", expected: gssapi.SecurityLayerIntegrity},
		{name: "Confidentiality", have: "minssf=56", expected: gssapi.SecurityLayerConfidentiality},
	}

	for _, etype := range suite.EveryEType {
		for _, tc := range testCases {
			t.Run(etype+"/"+tc.name, func(t *testing.T) {
				p.SetEType(t, etype)
				p.Exec(t, "Passw0rd-user\n", "kinit", "user")

				listener, address := p.Listen(t)

				var out bytes.Buffer

				cmd := exec.CommandContext(t.Context(), "docker", "exec", p.ID, "ldapwhoami", "-N", "-Q", "-Y", "GSSAPI", "-O", tc.have, "-H", "ldap://"+address)
				cmd.Stdout, cmd.Stderr = &out, &out
				require.NoError(t, cmd.Start())

				conn, err := listener.Accept()
				require.NoError(t, err)

				defer conn.Close()

				c := &ldap.Conn{Conn: conn}

				a, reply := suite.AcceptToken(t, kt, c.Credentials(t, "GSSAPI"), true, service.AcceptPACWithoutLogonInfo(true))
				require.NoError(t, a.Err)
				c.Respond(t, ldap.SASLBindInProgress, reply)

				assert.Empty(t, c.Credentials(t, "GSSAPI"))

				negotiation := p.AcceptorSession(t, a, gssapi.SecurityLayerIntegrity)

				offer, err := negotiation.Wrap([]byte{7, 0, 0xFF, 0xFF})
				require.NoError(t, err)
				c.Respond(t, ldap.SASLBindInProgress, offer)

				choice, err := negotiation.Unwrap(c.Credentials(t, "GSSAPI"))
				require.NoError(t, err)
				require.GreaterOrEqual(t, len(choice), 4)
				assert.Equal(t, byte(tc.expected), choice[0])
				c.Respond(t, 0, nil)

				if tc.expected != gssapi.SecurityLayerNone {
					a.Send++
					a.Receive++
					c.Conn = gssapi.NewSecureConn(c.Conn, p.AcceptorSession(t, a, tc.expected))
				}

				request := c.Receive(t)
				assert.Equal(t, byte(0x77), request[1].Tag)
				c.Send(t, request[0].Value[0], ldap.BER(0x78, ldap.BER(0x0A, []byte{0}), ldap.BER(0x04), ldap.BER(0x04), ldap.BER(0x8B, []byte("u:"+a.Creds.UserName()))))

				require.NoError(t, cmd.Wait(), out.String())
				assert.Equal(t, "u:user\n", out.String())
			})
		}
	}
}

func use(t *testing.T, c *ldap.Conn, name string) {
	t.Helper()

	fields := ldap.Elements(t, c.Request(t, ldap.BER(0x77, ldap.BER(0x80, []byte("1.3.6.1.4.1.4203.1.11.3")))).Value)
	assert.Equal(t, []byte{0}, fields[0].Value)
	assert.Equal(t, name, string(fields[len(fields)-1].Value))

	fields = ldap.Elements(t, c.Request(t, ldap.BER(0x6E, ldap.BER(0x04, []byte(ldap.Base)), ldap.BER(0x30, ldap.BER(0x04, []byte("description")), ldap.BER(0x04, []byte(suite.LongText))))).Value)
	assert.Equal(t, []byte{ldapCompareTrue}, fields[0].Value, string(fields[2].Value))

	entry := c.Request(t, ldap.BER(0x63, ldap.BER(0x04, []byte(ldap.Base)), ldap.BER(0x0A, []byte{0}), ldap.BER(0x0A, []byte{0}), ldap.BER(0x02, []byte{0}), ldap.BER(0x02, []byte{0}), ldap.BER(0x01, []byte{0}), ldap.BER(0x87, []byte("objectClass")), ldap.BER(0x30, ldap.BER(0x04, []byte("description")))))
	require.Equal(t, byte(0x64), entry.Tag)
	assert.True(t, bytes.Contains(entry.Value, []byte(suite.LongText)))
	assert.Equal(t, byte(0x65), c.Receive(t)[1].Tag)
}
