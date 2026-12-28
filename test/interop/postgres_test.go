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
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/gssapi"
	"github.com/go-krb5/krb5/service"
	"github.com/go-krb5/krb5/spnego"
)

func TestPostgresServer(t *testing.T) {
	forEach(t, func(i implementation) bool { return i.postgres }, func(t *testing.T, p *peer) {
		kt := p.keytab(t, "service")

		dial := func(t *testing.T) *postgresConn {
			t.Helper()

			conn, err := new(net.Dialer).DialContext(t.Context(), "tcp", net.JoinHostPort(p.ip, "5432"))
			require.NoError(t, err)
			t.Cleanup(func() { _ = conn.Close() })

			return &postgresConn{Conn: conn}
		}

		for _, etype := range everyEType {
			t.Run("Encrypted/"+etype, func(t *testing.T) {
				c := dial(t)
				c.start(t, postgresGSSENCRequest)

				answer := make([]byte, 1)
				_, err := io.ReadFull(c, answer)
				require.NoError(t, err)
				require.Equal(t, "G", string(answer))

				tokens := &conversation{in: c, out: c}

				i := initiateToken(t, p.login(t, "user", "Passw0rd-user", only(etype)), kt, postgresService, func(token []byte) []byte {
					tokens.put(t, token)

					return tokens.get(t)
				})

				c.Conn = gssapi.NewSecureConn(c.Conn, i.session(t, gssapi.SecurityLayerConfidentiality, postgresMaxToken, 0))
				c.start(t, postgresProtocol, "user", "user", "")
				c.use(t, "user@INTEROP.TEST|true|false")
			})

			t.Run("Authenticated/"+etype, func(t *testing.T) {
				c := dial(t)
				c.start(t, postgresProtocol, "user", "user", "")
				require.Equal(t, []byte{0, 0, 0, 7}, c.expect(t, 'R'))

				initiateToken(t, p.login(t, "user", "Passw0rd-user", only(etype)), kt, postgresService, func(token []byte) []byte {
					c.send(t, 'p', token)

					reply := c.expect(t, 'R')
					require.Equal(t, []byte{0, 0, 0, 8}, reply[:4])

					return reply[4:]
				})

				c.use(t, "user@INTEROP.TEST|false|false")
			})
		}

		t.Run("Delegation", func(t *testing.T) {
			c := dial(t)
			c.start(t, postgresProtocol, "user", "user", "")
			require.Equal(t, []byte{0, 0, 0, 7}, c.expect(t, 'R'))

			initiateToken(t, p.login(t, "user", "Passw0rd-user", "forwardable = true"), kt, postgresService, func(token []byte) []byte {
				c.send(t, 'p', token)

				return c.expect(t, 'R')[4:]
			}, spnego.Delegation())

			c.use(t, "user@INTEROP.TEST|false|true")
		})
	})
}

func TestPostgresClient(t *testing.T) {
	forEach(t, func(i implementation) bool { return i.postgres }, func(t *testing.T, p *peer) {
		kt := p.keytab(t, "service")

		for _, etype := range everyEType {
			for _, mode := range []string{"require", "disable"} {
				t.Run(etype+"/"+mode, func(t *testing.T) {
					p.setEType(t, etype)
					p.exec(t, "Passw0rd-user\n", "kinit", "-f", "user")

					listener, address := p.listen(t)
					host, port, err := net.SplitHostPort(address)
					require.NoError(t, err)

					var out bytes.Buffer

					cmd := exec.CommandContext(t.Context(), "docker", "exec", "-i", p.id, "psql", "-XAt", "host="+host+" port="+port+" user=user sslmode=disable gssdelegation=1 gssencmode="+mode) //nolint:gosec // The arguments are those of the tests.
					cmd.Stdin = strings.NewReader("select '" + webBody + "';\n")
					cmd.Stdout, cmd.Stderr = &out, &out
					require.NoError(t, cmd.Start())

					conn, err := listener.Accept()
					require.NoError(t, err)

					defer conn.Close()

					c := &postgresConn{Conn: conn}

					var a *accepted

					if mode == "require" {
						require.Equal(t, uint32(postgresGSSENCRequest), c.startup(t))

						_, err = c.Write([]byte("G"))
						require.NoError(t, err)

						a = acceptFrom(t, &conversation{in: c, out: c}, kt, true, service.AcceptPACWithoutLogonInfo(true))
						require.NoError(t, a.err)

						opts := []gssapi.SecurityLayerOption{gssapi.InitialSendSequenceNumber(a.send), gssapi.InitialReceiveSequenceNumber(a.receive)}
						if a.acceptorSubkey {
							opts = append(opts, gssapi.AcceptorSubkey())
						}

						session, err := gssapi.NewSecurityLayerSession(a.key, gssapi.SecurityLayerConfidentiality, false, postgresMaxToken, opts...)
						require.NoError(t, err)

						c.Conn = gssapi.NewSecureConn(c.Conn, session)
						require.Equal(t, uint32(postgresProtocol), c.startup(t))
					} else {
						require.Equal(t, uint32(postgresProtocol), c.startup(t))
						c.send(t, 'R', []byte{0, 0, 0, 7})

						var reply []byte

						a, reply = acceptToken(t, kt, c.expect(t, 'p'), true, service.AcceptPACWithoutLogonInfo(true))
						require.NoError(t, a.err)
						c.send(t, 'R', []byte{0, 0, 0, 8}, reply)
					}

					_, delegated := a.creds.DelegatedCredentials()
					assert.True(t, delegated)

					c.send(t, 'R', []byte{0, 0, 0, 0})
					c.send(t, 'S', []byte("server_version\x0017\x00"))
					c.send(t, 'Z', []byte("I"))
					assert.Contains(t, string(c.expect(t, 'Q')), webBody)

					value := []byte(webBody + a.creds.UserName())

					c.send(t, 'T', []byte{0, 1}, []byte("value\x00"), make([]byte, 6), []byte{0, 0, 0, 25, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0})
					c.send(t, 'D', []byte{0, 1}, binary.BigEndian.AppendUint32(nil, uint32(len(value))), value) //nolint:gosec // It is far shorter than 4 GiB.
					c.send(t, 'C', []byte("SELECT 1\x00"))
					c.send(t, 'Z', []byte("I"))

					require.NoError(t, cmd.Wait(), out.String())
					assert.True(t, webBody+"user\n" == out.String(), "%.200s", out.String())
				})
			}
		}
	})
}

type postgresConn struct {
	net.Conn
}

func (c *postgresConn) start(t *testing.T, code uint32, parameters ...string) {
	t.Helper()

	b := append(binary.BigEndian.AppendUint32(nil, code), strings.Join(parameters, "\x00")...)
	if len(parameters) > 0 {
		b = append(b, 0)
	}

	_, err := c.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(b)+4)), b...)) //nolint:gosec // It is far shorter than 4 GiB.
	require.NoError(t, err)
}

func (c *postgresConn) startup(t *testing.T) uint32 {
	t.Helper()

	return binary.BigEndian.Uint32(c.body(t))
}

func (c *postgresConn) body(t *testing.T) []byte {
	t.Helper()

	head := make([]byte, 4)
	_, err := io.ReadFull(c, head)
	require.NoError(t, err)

	b := make([]byte, binary.BigEndian.Uint32(head)-4)
	_, err = io.ReadFull(c, b)
	require.NoError(t, err)

	return b
}

func (c *postgresConn) send(t *testing.T, kind byte, parts ...[]byte) {
	t.Helper()

	b := bytes.Join(parts, nil)
	_, err := c.Write(append(binary.BigEndian.AppendUint32([]byte{kind}, uint32(len(b)+4)), b...)) //nolint:gosec // It is far shorter than 4 GiB.
	require.NoError(t, err)
}

func (c *postgresConn) expect(t *testing.T, kind byte) []byte {
	t.Helper()

	for {
		actual := make([]byte, 1)
		_, err := io.ReadFull(c, actual)
		require.NoError(t, err)

		b := c.body(t)
		if actual[0] == kind {
			return b
		}

		require.NotEqual(t, byte('E'), actual[0], string(b))
	}
}

func (c *postgresConn) use(t *testing.T, expected string) {
	t.Helper()

	require.Equal(t, []byte{0, 0, 0, 0}, c.expect(t, 'R'))
	c.expect(t, 'Z')

	c.send(t, 'Q', []byte("select principal || '|' || encrypted || '|' || credentials_delegated || '"+webBody+"' from pg_stat_gssapi where pid = pg_backend_pid()\x00"))

	assert.True(t, bytes.HasSuffix(c.expect(t, 'D'), []byte(expected+webBody)))
	c.expect(t, 'Z')
}
