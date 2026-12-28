// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package interop

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/gssapi"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/service"
	"github.com/go-krb5/krb5/spnego"
)

// RFC 4752 Section 3.1 and RFC 4511 Section 4.2.
func TestLDAPServer(t *testing.T) {
	forEach(t, func(i implementation) bool { return i.ldap }, func(t *testing.T, p *peer) {
		kt := p.keytab(t, "service")

		dial := func(t *testing.T) *ldapConn {
			t.Helper()

			conn, err := new(net.Dialer).DialContext(t.Context(), "tcp", net.JoinHostPort(p.ip, "389"))
			require.NoError(t, err)
			t.Cleanup(func() { _ = conn.Close() })

			return &ldapConn{Conn: conn}
		}

		for _, etype := range everyEType {
			for _, layer := range []gssapi.SecurityLayer{gssapi.SecurityLayerNone, gssapi.SecurityLayerIntegrity, gssapi.SecurityLayerConfidentiality} {
				t.Run("GSSAPI/"+etype+"/"+layer.String(), func(t *testing.T) {
					c := dial(t)

					var code byte

					i := initiateToken(t, p.login(t, "user", "Passw0rd-user", only(etype)), kt, ldapService, func(token []byte) (reply []byte) {
						code, reply = c.bind(t, "GSSAPI", token)

						return reply
					})
					require.Equal(t, byte(ldapSASLBindInProgress), code)

					code, offer := c.bind(t, "GSSAPI", nil)
					require.Equal(t, byte(ldapSASLBindInProgress), code)

					negotiation := i.session(t, gssapi.SecurityLayerIntegrity, 0, 0)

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

					code, _ = c.bind(t, "GSSAPI", choice)
					require.Zero(t, code)

					if layer != gssapi.SecurityLayerNone {
						c.Conn = gssapi.NewSecureConn(c.Conn, i.session(t, layer, int(binary.BigEndian.Uint32(offer)&0xFFFFFF), 1))
					}

					c.use(t, "dn:uid=user,cn=interop.test,cn=gssapi,cn=auth")
				})
			}
		}

		for _, etype := range everyEType {
			t.Run("GSSSPNEGO/"+etype, func(t *testing.T) {
				c := dial(t)
				s := spnego.SPNEGOClient(p.login(t, "user", "Passw0rd-user", only(etype)), ldapService, spnegoMutual)

				token, err := s.InitSecContext()
				require.NoError(t, err)

				b, err := token.Marshal()
				require.NoError(t, err)

				code, reply := c.bind(t, "GSS-SPNEGO", b)
				require.Zero(t, code)
				require.NoError(t, s.VerifyMutual(reply))

				session, err := s.NewSecurityLayerSession(gssapi.SecurityLayerConfidentiality, 0x10000, gssapi.MaxReceiveBufferSize(0))
				require.NoError(t, err)

				c.Conn = gssapi.NewSecureConn(c.Conn, session)
				c.use(t, "dn:uid=user,cn=interop.test,cn=gss-spnego,cn=auth")
			})
		}
	})
}

// RFC 4752 Section 3.2.
func TestLDAPClient(t *testing.T) {
	forEach(t, func(i implementation) bool { return i.ldap }, func(t *testing.T, p *peer) {
		kt := p.keytab(t, "service")

		testCases := []struct {
			name     string
			have     string
			expected gssapi.SecurityLayer
		}{
			{name: "None", have: "maxssf=0", expected: gssapi.SecurityLayerNone},
			{name: "Integrity", have: "minssf=1,maxssf=1", expected: gssapi.SecurityLayerIntegrity},
			{name: "Confidentiality", have: "minssf=56", expected: gssapi.SecurityLayerConfidentiality},
		}

		for _, etype := range everyEType {
			for _, tc := range testCases {
				t.Run(etype+"/"+tc.name, func(t *testing.T) {
					p.setEType(t, etype)
					p.exec(t, "Passw0rd-user\n", "kinit", "user")

					listener, address := p.listen(t)

					var out bytes.Buffer

					cmd := exec.CommandContext(t.Context(), "docker", "exec", p.id, "ldapwhoami", "-N", "-Q", "-Y", "GSSAPI", "-O", tc.have, "-H", "ldap://"+address) //nolint:gosec // The arguments are those of the tests.
					cmd.Stdout, cmd.Stderr = &out, &out
					require.NoError(t, cmd.Start())

					conn, err := listener.Accept()
					require.NoError(t, err)

					defer conn.Close()

					c := &ldapConn{Conn: conn}

					a, reply := acceptToken(t, kt, c.credentials(t, "GSSAPI"), true, service.AcceptPACWithoutLogonInfo(true))
					require.NoError(t, a.err)
					c.respond(t, ldapSASLBindInProgress, reply)

					assert.Empty(t, c.credentials(t, "GSSAPI"))

					negotiation := p.acceptorSession(t, a, gssapi.SecurityLayerIntegrity)

					offer, err := negotiation.Wrap([]byte{7, 0, 0xFF, 0xFF})
					require.NoError(t, err)
					c.respond(t, ldapSASLBindInProgress, offer)

					choice, err := negotiation.Unwrap(c.credentials(t, "GSSAPI"))
					require.NoError(t, err)
					require.GreaterOrEqual(t, len(choice), 4)
					assert.Equal(t, byte(tc.expected), choice[0])
					c.respond(t, 0, nil)

					if tc.expected != gssapi.SecurityLayerNone {
						a.send++
						a.receive++
						c.Conn = gssapi.NewSecureConn(c.Conn, p.acceptorSession(t, a, tc.expected))
					}

					request := c.receive(t)
					assert.Equal(t, byte(0x77), request[1].tag)
					c.write(t, request[0].value[0], ber(0x78, ber(0x0A, []byte{0}), ber(0x04), ber(0x04), ber(0x8B, []byte("u:"+a.creds.UserName()))))

					require.NoError(t, cmd.Wait(), out.String())
					assert.Equal(t, "u:user\n", out.String())
				})
			}
		}
	})
}

func TestLDAPSearch(t *testing.T) {
	forEach(t, func(i implementation) bool { return i.ldapSearch }, func(t *testing.T, p *peer) {
		kt := p.keytab(t, "service")

		testCases := []struct {
			name string
			have string
		}{
			{name: "None", have: "plain"},
			{name: "Confidentiality", have: "signing"},
		}

		for _, etype := range p.etypes {
			for _, tc := range testCases {
				t.Run(etype+"/"+tc.name, func(t *testing.T) {
					p.setEType(t, etype)

					listener, address := p.listen(t)

					_, port, err := net.SplitHostPort(address)
					require.NoError(t, err)

					var out bytes.Buffer

					cmd := exec.CommandContext(t.Context(), "docker", "exec", p.id, "gsspeer", "search", port, tc.have) //nolint:gosec // The arguments are those of the tests.
					cmd.Stdout, cmd.Stderr = &out, &out
					require.NoError(t, cmd.Start())

					conn, err := listener.Accept()
					require.NoError(t, err)

					defer conn.Close()

					c := &ldapConn{Conn: conn}

					var st spnego.SPNEGOToken
					require.NoError(t, st.Unmarshal(c.credentials(t, "GSS-SPNEGO")))

					ok, _, status := spnego.SPNEGOService(kt, append(p.acceptor, service.AcceptPACWithoutLogonInfo(true))...).AcceptSecContext(&st)
					require.True(t, ok, status.Error())

					reply, err := st.ResponseToken()
					require.NoError(t, err)
					c.respond(t, 0, reply)

					if tc.have == "signing" {
						var req messages.APReq
						require.NoError(t, req.Unmarshal(st.NegTokenInit.MechTokenBytes))
						require.NoError(t, req.Ticket.DecryptEncPart(kt, nil))

						session, err := gssapi.NewSecurityLayerSession(req.Ticket.DecryptedEncPart.Key, gssapi.SecurityLayerConfidentiality, false, 0, gssapi.AcceptorSubkey(), gssapi.InitialReceiveSequenceNumber(0), gssapi.AllowSharedKeystream())
						require.NoError(t, err)

						c.Conn = gssapi.NewSecureConn(c.Conn, session)
					}

					request := c.receive(t)
					assert.Equal(t, byte(0x63), request[1].tag)

					id := ber(0x02, request[0].value)
					entry := ber(0x64, ber(0x04, []byte(ldapBase)), ber(0x30, ber(0x30, ber(0x04, []byte("description")), ber(0x31, ber(0x04, []byte(webBody))))))

					_, err = c.Write(append(ber(0x30, id, entry), ber(0x30, id, ber(0x65, ber(0x0A, []byte{0}), ber(0x04), ber(0x04)))...))
					require.NoError(t, err)

					require.NoError(t, cmd.Wait(), out.String())
					assert.Equal(t, webBody+"\n", out.String())
				})
			}
		}
	})
}

type ldapConn struct {
	net.Conn

	id byte
}

type element struct {
	tag   byte
	value []byte
}

func (c *ldapConn) bind(t *testing.T, mechanism string, token []byte) (code byte, reply []byte) {
	t.Helper()

	response := c.request(t, ber(0x60, ber(0x02, []byte{3}), ber(0x04), ber(0xA3, ber(0x04, []byte(mechanism)), ber(0x04, token))))
	require.Equal(t, byte(0x61), response.tag)

	fields := elements(t, response.value)

	for _, f := range fields {
		if f.tag == 0x87 {
			reply = f.value
		}
	}

	require.Contains(t, []byte{0, ldapSASLBindInProgress}, fields[0].value[0], string(fields[2].value))

	return fields[0].value[0], reply
}

func (c *ldapConn) use(t *testing.T, name string) {
	t.Helper()

	fields := elements(t, c.request(t, ber(0x77, ber(0x80, []byte("1.3.6.1.4.1.4203.1.11.3")))).value)
	assert.Equal(t, []byte{0}, fields[0].value)
	assert.Equal(t, name, string(fields[len(fields)-1].value))

	fields = elements(t, c.request(t, ber(0x6E, ber(0x04, []byte(ldapBase)), ber(0x30, ber(0x04, []byte("description")), ber(0x04, []byte(webBody))))).value)
	assert.Equal(t, []byte{ldapCompareTrue}, fields[0].value, string(fields[2].value))

	entry := c.request(t, ber(0x63, ber(0x04, []byte(ldapBase)), ber(0x0A, []byte{0}), ber(0x0A, []byte{0}), ber(0x02, []byte{0}), ber(0x02, []byte{0}), ber(0x01, []byte{0}), ber(0x87, []byte("objectClass")), ber(0x30, ber(0x04, []byte("description")))))
	require.Equal(t, byte(0x64), entry.tag)
	assert.True(t, bytes.Contains(entry.value, []byte(webBody)))
	assert.Equal(t, byte(0x65), c.receive(t)[1].tag)
}

func (c *ldapConn) credentials(t *testing.T, mechanism string) []byte {
	t.Helper()

	message := c.receive(t)
	require.Equal(t, byte(0x60), message[1].tag)

	c.id = message[0].value[0]

	sasl := elements(t, elements(t, message[1].value)[2].value)
	require.Equal(t, mechanism, string(sasl[0].value))

	if len(sasl) == 1 {
		return nil
	}

	return sasl[1].value
}

func (c *ldapConn) respond(t *testing.T, code byte, token []byte) {
	t.Helper()

	c.write(t, c.id, ber(0x61, ber(0x0A, []byte{code}), ber(0x04), ber(0x04), ber(0x87, token)))
}

func (c *ldapConn) request(t *testing.T, operation []byte) element {
	t.Helper()

	c.id++
	c.write(t, c.id, operation)

	return c.receive(t)[1]
}

func (c *ldapConn) write(t *testing.T, id byte, operation []byte) {
	t.Helper()

	_, err := c.Write(ber(0x30, ber(0x02, []byte{id}), operation))
	require.NoError(t, err)
}

func (c *ldapConn) receive(t *testing.T) []element {
	t.Helper()

	return elements(t, next(t, c).value)
}

func ber(tag byte, parts ...[]byte) []byte {
	value := bytes.Join(parts, nil)

	return append(binary.BigEndian.AppendUint32([]byte{tag, 0x84}, uint32(len(value))), value...) //nolint:gosec // The messages are far shorter than 4 GiB.
}

func elements(t *testing.T, b []byte) (es []element) {
	t.Helper()

	for r := bytes.NewReader(b); r.Len() > 0; {
		es = append(es, next(t, r))
	}

	return es
}

func next(t *testing.T, r io.Reader) element {
	t.Helper()

	head := make([]byte, 2)
	_, err := io.ReadFull(r, head)
	require.NoError(t, err)

	size := uint64(head[1])

	if head[1] > 0x80 {
		length := make([]byte, 8)
		_, err = io.ReadFull(r, length[8-head[1]&0x7F:])
		require.NoError(t, err)

		size = binary.BigEndian.Uint64(length)
	}

	value := make([]byte, size)
	_, err = io.ReadFull(r, value)
	require.NoError(t, err)

	return element{tag: head[0], value: value}
}
