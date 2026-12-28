// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package impacket

import (
	"bytes"
	"net"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/gssapi"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/service"
	"github.com/go-krb5/krb5/spnego"

	"github.com/go-krb5/krb5/test/interop/internal/ldap"
	"github.com/go-krb5/krb5/test/interop/internal/suite"
)

func TestInterop(t *testing.T) {
	suite.Run(t, implementation)
}

func TestLDAPSearch(t *testing.T) {
	p := suite.Start(t, implementation)
	kt := p.Keytab(t, "service")

	testCases := []struct {
		name string
		have string
	}{
		{name: "None", have: "plain"},
		{name: "Confidentiality", have: "signing"},
	}

	for _, etype := range p.ETypes {
		for _, tc := range testCases {
			t.Run(etype+"/"+tc.name, func(t *testing.T) {
				p.SetEType(t, etype)

				listener, address := p.Listen(t)

				_, port, err := net.SplitHostPort(address)
				require.NoError(t, err)

				var out bytes.Buffer

				cmd := exec.CommandContext(t.Context(), "docker", "exec", p.ID, "gsspeer", "search", port, tc.have)
				cmd.Stdout, cmd.Stderr = &out, &out
				require.NoError(t, cmd.Start())

				conn, err := listener.Accept()
				require.NoError(t, err)

				defer conn.Close()

				c := &ldap.Conn{Conn: conn}

				var st spnego.SPNEGOToken
				require.NoError(t, st.Unmarshal(c.Credentials(t, "GSS-SPNEGO")))

				ok, _, status := spnego.SPNEGOService(kt, append(p.Acceptor, service.AcceptPACWithoutLogonInfo(true))...).AcceptSecContext(&st)
				require.True(t, ok, status.Error())

				reply, err := st.ResponseToken()
				require.NoError(t, err)
				c.Respond(t, 0, reply)

				if tc.have == "signing" {
					var req messages.APReq
					require.NoError(t, req.Unmarshal(st.NegTokenInit.MechTokenBytes))
					require.NoError(t, req.Ticket.DecryptEncPart(kt, nil))

					session, err := gssapi.NewSecurityLayerSession(req.Ticket.DecryptedEncPart.Key, gssapi.SecurityLayerConfidentiality, false, 0, gssapi.AcceptorSubkey(), gssapi.InitialReceiveSequenceNumber(0), gssapi.AllowSharedKeystream())
					require.NoError(t, err)

					c.Conn = gssapi.NewSecureConn(c.Conn, session)
				}

				request := c.Receive(t)
				assert.Equal(t, byte(0x63), request[1].Tag)

				id := ldap.BER(0x02, request[0].Value)
				entry := ldap.BER(0x64, ldap.BER(0x04, []byte(ldap.Base)), ldap.BER(0x30, ldap.BER(0x30, ldap.BER(0x04, []byte("description")), ldap.BER(0x31, ldap.BER(0x04, []byte(suite.LongText))))))

				_, err = c.Write(append(ldap.BER(0x30, id, entry), ldap.BER(0x30, id, ldap.BER(0x65, ldap.BER(0x0A, []byte{0}), ldap.BER(0x04), ldap.BER(0x04)))...))
				require.NoError(t, err)

				require.NoError(t, cmd.Wait(), out.String())
				assert.Equal(t, suite.LongText+"\n", out.String())
			})
		}
	}
}
