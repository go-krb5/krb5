// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

//nolint:goconst,gosec // These are tests, although other packages run them.
package suite

import (
	"bytes"
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/gssapi"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/service"
	"github.com/go-krb5/krb5/spnego"
)

// RFC 4121 Section 4.2.4, RFC 1964 Section 1.2.2 and RFC 4757 Section 7.3.
func testMessages(t *testing.T, p *Peer) {
	for _, etype := range p.messageETypes() {
		for _, layer := range []gssapi.SecurityLayer{gssapi.SecurityLayerConfidentiality, gssapi.SecurityLayerIntegrity} {
			if layer == gssapi.SecurityLayerIntegrity && p.WithoutIntegrityOnly {
				continue
			}

			t.Run(etype+"/Initiator/"+layerNames[layer], func(t *testing.T) {
				p.skipWithoutAcceptor(t)
				p.allowETypes(t, etype)

				c, s := p.InitiateContext(t, p.Login(t, "user", "Passw0rd-user", Only(etype)), []string{"accept", "echo"}, Mutual)

				session, err := s.NewSecurityLayerSession(layer, 0, gssapi.AllowReplayableIntegrity())
				require.NoError(t, err)

				c.echo(t, session)
			})

			t.Run(etype+"/Acceptor/"+layerNames[layer], func(t *testing.T) {
				p.SetEType(t, etype)

				a := p.acceptContext(t, []string{"init", "krb5", Hostname, "echo"})
				require.NoError(t, a.Err)

				a.echo(t, p.AcceptorSession(t, a, layer))
			})
		}
	}
}

// RFC 2743 Section 1.2.3.
func testReplayedMessage(t *testing.T, p *Peer) {
	p.SetEType(t, AES256)

	a := p.acceptContext(t, []string{"init", "krb5", Hostname, "echo"})
	require.NoError(t, a.Err)

	message, err := p.AcceptorSession(t, a, gssapi.SecurityLayerConfidentiality).Wrap([]byte("once"))
	require.NoError(t, err)

	a.Put(t, message)
	a.Get(t)
	a.Put(t, message)
	require.NoError(t, a.In.Close())

	assert.Equal(t, p.IgnoresReplays, a.Cmd.Wait() == nil, a.Stderr.String())
}

// RFC 4121 Section 4.2.6.1, RFC 1964 Section 1.2.1 and RFC 4757 Section 7.2.
func testMessageIntegrityCodes(t *testing.T, p *Peer) {
	for _, etype := range p.messageETypes() {
		t.Run(etype, func(t *testing.T) {
			p.SetEType(t, etype)

			a := p.acceptContext(t, []string{"init", "krb5", Hostname, "mic"})
			require.NoError(t, a.Err)

			if len(p.AcceptorLayer) > 0 {
				a.Receive = math.MaxUint32
			}

			for i, message := range messageSizes {
				a.Put(t, message)
				a.Put(t, a.mic(t, message, uint64(i)))

				if p.LongMIC && etype == DES3 {
					_, err := gssapi.VerifyRFC1964MIC(a.Get(t), message, a.Key, false)
					assert.ErrorContains(t, err, "malformed RFC 1964 MIC token")

					continue
				}

				a.verify(t, a.Get(t), message, uint64(i))
			}

			a.end(t)
		})
	}
}

// RFC 4121 Section 2.
func testSubkeys(t *testing.T, p *Peer) {
	for _, etype := range p.messageETypes() {
		t.Run(etype+"/Initiator", func(t *testing.T) {
			p.skipWithoutAcceptor(t)
			p.allowETypes(t, etype)

			assert.NotEmpty(t, p.initiate(t, p.Login(t, "user", "Passw0rd-user", Only(etype)), append(p.Subkey, Mutual, spnego.InitiatorSubkey())...))
		})

		t.Run(etype+"/Acceptor", func(t *testing.T) {
			assert.Equal(t, "user", p.accept(t, etype, []string{"init", "spnego", Hostname}, service.AssertAcceptorSubkey(true)).UserName())
		})
	}
}

// RFC 4178 Section 5.
func testMechListMIC(t *testing.T, p *Peer) {
	for _, etype := range []string{AES256, AES128} {
		t.Run(etype, func(t *testing.T) {
			p.allowETypes(t, etype)

			s := spnego.SPNEGOClient(p.Login(t, "user", "Passw0rd-user", Only(etype)), ServicePrincipal, append(p.Initiator, Mutual)...)

			token, err := s.InitSecContext()
			require.NoError(t, err)

			st, ok := token.(*spnego.SPNEGOToken)
			require.True(t, ok)

			// A service answers a checksum with its own, and otherwise leaves it out.
			mic, next := initiatorMIC(t, p, st.NegTokenInit)
			st.NegTokenInit.MechListMIC = mic

			b, err := st.Marshal()
			require.NoError(t, err)

			c := p.Converse(t, "accept")
			c.Put(t, b)

			var reply spnego.NegTokenResp

			have := c.Get(t)
			require.NoError(t, reply.Unmarshal(have))
			require.NotEmpty(t, reply.MechListMIC)

			forged := reply
			forged.MechListMIC = bytes.Clone(reply.MechListMIC)
			forged.MechListMIC[len(forged.MechListMIC)-1] ^= 0xFF

			b, err = forged.Marshal()
			require.NoError(t, err)
			require.ErrorContains(t, s.VerifyMutual(b), "mechListMIC does not verify")
			require.NoError(t, s.VerifyMutual(have))

			// The acceptor waits for another checksum in this state, which SPNEGO doesn't make. Heimdal does this, and refused
			// one that was made here, so only its own checksum is tested.
			if spnego.NegState(reply.NegState) == spnego.NegStateAcceptIncomplete {
				return
			}

			// Each checksum was a message of its side, and has a sequence number.
			session, err := s.NewSecurityLayerSession(gssapi.SecurityLayerConfidentiality, 0, gssapi.InitialSendSequenceNumber(next))
			require.NoError(t, err)
			assert.NotEmpty(t, c.Exchange(t, session))
		})
	}
}

func initiatorMIC(t *testing.T, p *Peer, n spnego.NegTokenInit) (mic []byte, next uint64) {
	t.Helper()

	var token spnego.KRB5Token

	require.NoError(t, token.Unmarshal(n.MechTokenBytes))
	require.NoError(t, token.APReq.Ticket.DecryptEncPart(p.Keytab(t, "service"), nil))
	require.NoError(t, token.APReq.DecryptAuthenticator(token.APReq.Ticket.DecryptedEncPart.Key))

	payload, err := asn1.Marshal(n.MechTypes)
	require.NoError(t, err)

	seq := uint64(uint32(token.APReq.Authenticator.SeqNumber))
	mt := gssapi.MICToken{SndSeqNum: seq, Payload: payload}

	require.NoError(t, mt.SetChecksum(contextKey(token.APReq, messages.EncAPRepPart{}), keyusage.GSSAPI_INITIATOR_SIGN))

	mic, err = mt.Marshal()
	require.NoError(t, err)

	return mic, seq + 1
}

// RFC 4121 Section 4.1.1.2.
func testChannelBinding(t *testing.T, p *Peer) {
	p.SetEType(t, AES256)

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
		binding := &gssapi.ChannelBinding{InitiatorAddrType: p.BindingAddressType, AcceptorAddrType: p.BindingAddressType, ApplicationData: []byte(tc.have)}

		t.Run("Initiator/"+tc.name, func(t *testing.T) {
			accepted := tc.accepted || p.IgnoresBindings

			c := p.Converse(t, append([]string{"accept"}, append(tc.peer, "echo")...)...)
			s := spnego.SPNEGOClient(p.Login(t, "user", "Passw0rd-user", Only(AES256)), ServicePrincipal, append(p.Initiator, Mutual, spnego.ChannelBinding(binding))...)

			token, err := s.InitSecContext()
			require.NoError(t, err)

			b, err := token.Marshal()
			require.NoError(t, err)

			c.Put(t, b)
			require.NoError(t, c.In.Close())

			if accepted {
				require.NoError(t, s.VerifyMutual(c.Get(t)))
			}

			assert.Equal(t, accepted, c.Cmd.Wait() == nil, c.Stderr.String())
		})

		t.Run("Acceptor/"+tc.name, func(t *testing.T) {
			a := p.acceptContext(t, append([]string{"init", "krb5", Hostname}, append(tc.peer, "echo")...), service.RequireChannelBinding(binding))
			if tc.expected {
				require.NoError(t, a.Err)

				return
			}

			assert.Error(t, a.Err)
		})
	}
}

func (p *Peer) skipWithoutAcceptor(t *testing.T) {
	t.Helper()

	if p.WithoutAcceptor {
		t.Skip("The peer has no services")
	}
}

func (c *Conversation) echo(t *testing.T, session *gssapi.SecurityLayerSession) {
	t.Helper()

	for _, message := range messageSizes {
		b, err := session.Wrap(message)
		require.NoError(t, err)

		c.Put(t, b)

		b, err = session.Unwrap(c.Get(t))
		require.NoError(t, err)
		require.True(t, bytes.Equal(message, b))
	}

	c.end(t)
}

func (c *Conversation) end(t *testing.T) {
	t.Helper()

	require.NoError(t, c.In.Close())
	require.NoError(t, c.Cmd.Wait(), c.Stderr.String())
}

func (a *Accepted) mic(t *testing.T, message []byte, n uint64) []byte {
	t.Helper()

	if gssapi.UsesRFC1964Tokens(a.Key.KeyType) {
		b, err := gssapi.NewRFC1964MIC(message, a.Key, true, uint32(a.Send+n))
		require.NoError(t, err)

		return b
	}

	token := gssapi.MICToken{Flags: gssapi.MICTokenFlagSentByAcceptor, SndSeqNum: a.Send + n, Payload: message}
	if a.AcceptorSubkey {
		token.Flags |= gssapi.MICTokenFlagAcceptorSubkey
	}

	require.NoError(t, token.SetChecksum(a.Key, keyusage.GSSAPI_ACCEPTOR_SIGN))

	b, err := token.Marshal()
	require.NoError(t, err)

	return b
}

func (a *Accepted) verify(t *testing.T, mic, message []byte, n uint64) {
	t.Helper()

	if gssapi.UsesRFC1964Tokens(a.Key.KeyType) {
		seq, err := gssapi.VerifyRFC1964MIC(mic, message, a.Key, false)
		require.NoError(t, err)
		assert.Equal(t, uint32(a.Receive+n), seq)

		return
	}

	var token gssapi.MICToken
	require.NoError(t, token.Unmarshal(mic, false))

	token.Payload = message

	ok, err := token.Verify(a.Key, keyusage.GSSAPI_INITIATOR_SIGN)
	require.NoError(t, err)
	assert.True(t, ok)

	if a.Receive == math.MaxUint32 {
		assert.Equal(t, uint64(uint32(a.Receive+n)), token.SndSeqNum)

		return
	}

	assert.Equal(t, a.Receive+n, token.SndSeqNum)
}
