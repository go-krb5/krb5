// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package interop

import (
	"bytes"
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/gssapi"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/service"
	"github.com/go-krb5/krb5/spnego"
)

// RFC 4121 Section 4.2.4, RFC 1964 Section 1.2.2 and RFC 4757 Section 7.3.
func TestMessages(t *testing.T) {
	forEach(t, func(i implementation) bool { return !i.withoutMessages }, func(t *testing.T, p *peer) {
		for _, etype := range p.messageETypes() {
			for _, layer := range []gssapi.SecurityLayer{gssapi.SecurityLayerConfidentiality, gssapi.SecurityLayerIntegrity} {
				if layer == gssapi.SecurityLayerIntegrity && p.withoutIntegrityOnly {
					continue
				}

				t.Run(etype+"/Initiator/"+layerNames[layer], func(t *testing.T) {
					p.skipWithoutAcceptor(t)
					p.allowETypes(t, etype)

					c, s := p.initiateContext(t, p.login(t, "user", "Passw0rd-user", only(etype)), []string{"accept", "echo"}, spnegoMutual)

					session, err := s.NewSecurityLayerSession(layer, 0, gssapi.AllowReplayableIntegrity())
					require.NoError(t, err)

					c.echo(t, session)
				})

				t.Run(etype+"/Acceptor/"+layerNames[layer], func(t *testing.T) {
					p.setEType(t, etype)

					a := p.acceptContext(t, []string{"init", "krb5", hostname, "echo"})
					require.NoError(t, a.err)

					a.echo(t, p.acceptorSession(t, a, layer))
				})
			}
		}
	})
}

// RFC 2743 Section 1.2.3.
func TestReplayedMessage(t *testing.T) {
	forEach(t, func(i implementation) bool { return !i.withoutMessages }, func(t *testing.T, p *peer) {
		p.setEType(t, aes256)

		a := p.acceptContext(t, []string{"init", "krb5", hostname, "echo"})
		require.NoError(t, a.err)

		message, err := p.acceptorSession(t, a, gssapi.SecurityLayerConfidentiality).Wrap([]byte("once"))
		require.NoError(t, err)

		a.put(t, message)
		a.get(t)
		a.put(t, message)
		require.NoError(t, a.in.Close())

		assert.Equal(t, p.ignoresReplays, a.cmd.Wait() == nil, a.stderr.String())
	})
}

// RFC 4121 Section 4.2.6.1, RFC 1964 Section 1.2.1 and RFC 4757 Section 7.2.
func TestMessageIntegrityCodes(t *testing.T) {
	forEach(t, func(i implementation) bool { return !i.withoutMessages && !i.withoutMICs }, func(t *testing.T, p *peer) {
		for _, etype := range p.messageETypes() {
			t.Run(etype, func(t *testing.T) {
				p.setEType(t, etype)

				a := p.acceptContext(t, []string{"init", "krb5", hostname, "mic"})
				require.NoError(t, a.err)

				if len(p.acceptorLayer) > 0 {
					a.receive = math.MaxUint32
				}

				for i, message := range messageSizes {
					a.put(t, message)
					a.put(t, a.mic(t, message, uint64(i)))

					if p.longMIC && etype == des3 {
						_, err := gssapi.VerifyRFC1964MIC(a.get(t), message, a.key, false)
						assert.ErrorContains(t, err, "malformed RFC 1964 MIC token")

						continue
					}

					a.verify(t, a.get(t), message, uint64(i))
				}

				a.end(t)
			})
		}
	})
}

// RFC 4121 Section 2.
func TestSubkeys(t *testing.T) {
	forEach(t, nil, func(t *testing.T, p *peer) {
		for _, etype := range p.messageETypes() {
			t.Run(etype+"/Initiator", func(t *testing.T) {
				p.skipWithoutAcceptor(t)
				p.allowETypes(t, etype)

				assert.NotEmpty(t, p.initiate(t, p.login(t, "user", "Passw0rd-user", only(etype)), append(p.subkey, spnegoMutual, spnego.InitiatorSubkey())...))
			})

			t.Run(etype+"/Acceptor", func(t *testing.T) {
				assert.Equal(t, "user", p.accept(t, etype, []string{"init", "spnego", hostname}, service.AssertAcceptorSubkey(true)).UserName())
			})
		}
	})
}

// RFC 4121 Section 4.1.1.2.
func TestChannelBinding(t *testing.T) {
	forEach(t, func(i implementation) bool { return !i.withoutChannelBinding }, func(t *testing.T, p *peer) {
		p.setEType(t, aes256)

		testCases := []struct {
			name     string
			have     string
			peer     []string
			accepted bool
			expected bool
		}{
			{name: "Same", have: "tls-server-end-point:one", peer: []string{"bind=tls-server-end-point:one"}, accepted: true, expected: true},
			{name: "Different", have: "tls-server-end-point:one", peer: []string{"bind=tls-server-end-point:two"}},
			{name: "OnlyOfTheInitiator", have: "tls-server-end-point:one", accepted: true},
		}

		for _, tc := range testCases {
			binding := &gssapi.ChannelBinding{InitiatorAddrType: p.bindingAddressType, AcceptorAddrType: p.bindingAddressType, ApplicationData: []byte(tc.have)}

			t.Run("Initiator/"+tc.name, func(t *testing.T) {
				accepted := tc.accepted || p.ignoresBindings

				c := p.converse(t, append([]string{"accept"}, append(tc.peer, "echo")...)...)
				s := spnego.SPNEGOClient(p.login(t, "user", "Passw0rd-user", only(aes256)), servicePrincipal, append(p.initiator, spnegoMutual, spnego.ChannelBinding(binding))...)

				token, err := s.InitSecContext()
				require.NoError(t, err)

				b, err := token.Marshal()
				require.NoError(t, err)

				c.put(t, b)
				require.NoError(t, c.in.Close())

				if accepted {
					require.NoError(t, s.VerifyMutual(c.get(t)))
				}

				assert.Equal(t, accepted, c.cmd.Wait() == nil, c.stderr.String())
			})

			t.Run("Acceptor/"+tc.name, func(t *testing.T) {
				a := p.acceptContext(t, append([]string{"init", "krb5", hostname}, append(tc.peer, "echo")...), service.RequireChannelBinding(binding))
				if tc.expected {
					require.NoError(t, a.err)

					return
				}

				assert.Error(t, a.err)
			})
		}
	})
}

func (p *peer) skipWithoutAcceptor(t *testing.T) {
	t.Helper()

	if p.withoutAcceptor {
		t.Skip("The peer has no services")
	}
}

func (c *conversation) echo(t *testing.T, session *gssapi.SecurityLayerSession) {
	t.Helper()

	for _, message := range messageSizes {
		b, err := session.Wrap(message)
		require.NoError(t, err)

		c.put(t, b)

		b, err = session.Unwrap(c.get(t))
		require.NoError(t, err)
		require.True(t, bytes.Equal(message, b))
	}

	c.end(t)
}

func (c *conversation) end(t *testing.T) {
	t.Helper()

	require.NoError(t, c.in.Close())
	require.NoError(t, c.cmd.Wait(), c.stderr.String())
}

func (a *accepted) mic(t *testing.T, message []byte, n uint64) []byte {
	t.Helper()

	if gssapi.UsesRFC1964Tokens(a.key.KeyType) {
		b, err := gssapi.NewRFC1964MIC(message, a.key, true, uint32(a.send+n)) //nolint:gosec // RFC 1964 Section 1.2.1.2 has 32 bits.
		require.NoError(t, err)

		return b
	}

	token := gssapi.MICToken{Flags: gssapi.MICTokenFlagSentByAcceptor, SndSeqNum: a.send + n, Payload: message}
	if a.acceptorSubkey {
		token.Flags |= gssapi.MICTokenFlagAcceptorSubkey
	}

	require.NoError(t, token.SetChecksum(a.key, keyusage.GSSAPI_ACCEPTOR_SIGN))

	b, err := token.Marshal()
	require.NoError(t, err)

	return b
}

func (a *accepted) verify(t *testing.T, mic, message []byte, n uint64) {
	t.Helper()

	if gssapi.UsesRFC1964Tokens(a.key.KeyType) {
		seq, err := gssapi.VerifyRFC1964MIC(mic, message, a.key, false)
		require.NoError(t, err)
		assert.Equal(t, uint32(a.receive+n), seq) //nolint:gosec // RFC 1964 Section 1.2.1.2 has 32 bits.

		return
	}

	var token gssapi.MICToken
	require.NoError(t, token.Unmarshal(mic, false))

	token.Payload = message

	ok, err := token.Verify(a.key, keyusage.GSSAPI_INITIATOR_SIGN)
	require.NoError(t, err)
	assert.True(t, ok)

	if a.receive == math.MaxUint32 {
		assert.Equal(t, uint64(uint32(a.receive+n)), token.SndSeqNum) //nolint:gosec // The peer counts 32 bits.

		return
	}

	assert.Equal(t, a.receive+n, token.SndSeqNum)
}
