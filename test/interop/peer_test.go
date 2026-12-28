// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package interop

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/client"
	"github.com/go-krb5/krb5/config"
	"github.com/go-krb5/krb5/credentials"
	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/gssapi"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/keytab"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/service"
	"github.com/go-krb5/krb5/spnego"
	"github.com/go-krb5/krb5/types"
)

type implementation struct {
	name   string
	etypes []string

	kdc       bool
	passwords bool
	ccache    bool
	aliases   bool
	transited bool
	s4u2self  bool
	s4u2proxy bool
	pac       bool
	trusts    bool

	passwordOverUDP       bool
	startsAtZero          bool
	limitsETypes          bool
	withoutDelegation     bool
	withoutMessages       bool
	withoutLegacyMessages bool
	withoutMICs           bool
	withoutAcceptor       bool
	withoutIntegrityOnly  bool
	ignoresDelegation     bool
	ignoresBindings       bool
	ignoresReplays        bool
	withoutChannelBinding bool
	withoutCache          bool
	withoutUserToUser     bool
	reports               string
	refusal               string
	changesRenewal        bool
	withoutForwarded      bool
	longMIC               bool
	bindingAddressType    uint32
	application           bool
	ldap                  bool
	ldapSearch            bool
	postgres              bool
	webClient             bool
	webServer             bool
	webDelegates          bool
	webDelegation         bool

	subkey        []spnego.KRB5TokenOption
	initiator     []spnego.KRB5TokenOption
	acceptor      []func(*service.Settings)
	acceptorLayer []gssapi.SecurityLayerOption
}

type peer struct {
	implementation

	id string
	ip string
}

type conversation struct {
	in     io.WriteCloser
	out    io.Reader
	stderr *bytes.Buffer
	cmd    *exec.Cmd
}

type initiated struct {
	key            types.EncryptionKey
	send           uint64
	receive        uint64
	acceptorSubkey bool
}

type accepted struct {
	*conversation

	err   error
	creds *credentials.Credentials

	key            types.EncryptionKey
	send           uint64
	receive        uint64
	acceptorSubkey bool
}

// RFC 4121 Section 1 has the older encryption types keep the messages of RFC 1964 and RFC 4757.
func (i implementation) messageETypes() []string {
	if !i.withoutLegacyMessages {
		return i.etypes
	}

	return slices.DeleteFunc(slices.Clone(i.etypes), func(etype string) bool { return etype == rc4 || etype == des3 })
}

func start(t *testing.T, i implementation) *peer {
	t.Helper()

	crypto.RegisterDeprecatedDes3CbcSha1Kd()
	crypto.RegisterDeprecatedRC4HMAC()
	crypto.RegisterCamellia()

	return run(t, i)
}

func run(t *testing.T, i implementation, options ...string) *peer {
	t.Helper()

	images := cmp.Or(os.Getenv("INTEROP_IMAGES"), "go-krb5-interop")
	args := append([]string{"run", "-d", "--label", images, "--add-host", "web.interop.test:host-gateway"}, options...)
	p := &peer{implementation: i, id: docker(t, append(args, images+"-"+i.name)...)}
	t.Cleanup(func() { docker(t, "rm", "-f", p.id) })

	require.Eventually(t, func() bool {
		return strings.HasSuffix(docker(t, "logs", p.id), "ready")
	}, 90*time.Second, 500*time.Millisecond)

	p.ip = docker(t, "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", p.id)

	return p
}

func docker(t *testing.T, args ...string) string {
	t.Helper()

	var stderr bytes.Buffer

	cmd := exec.Command("docker", args...) //nolint:gosec // The arguments are those of the tests.
	cmd.Stderr = &stderr

	out, err := cmd.Output()
	require.NoError(t, err, stderr.String())

	return strings.TrimSpace(string(out))
}

func (p *peer) exec(t *testing.T, input string, args ...string) {
	t.Helper()

	cmd := exec.Command("docker", append([]string{"exec", "-i", p.id}, args...)...) //nolint:gosec // The arguments are those of the tests.
	cmd.Stdin = strings.NewReader(input)

	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
}

func (p *peer) config(t *testing.T, settings ...string) *config.Config {
	t.Helper()

	var libdefaults, sections []string

	for _, s := range settings {
		if strings.HasPrefix(s, "[") {
			sections = append(sections, s)
		} else {
			libdefaults = append(libdefaults, " "+s)
		}
	}

	cfg, err := config.NewFromString(fmt.Sprintf(`[libdefaults]
 default_realm = INTEROP.TEST
 dns_lookup_kdc = false
 dns_lookup_realm = false
 dns_canonicalize_hostname = false
 rdns = false
 allow_weak_crypto = true
%[2]s
[realms]
 INTEROP.TEST = {
  kdc = %[1]s:88
  kpasswd_server = %[1]s:464
 }
 FAR.TEST = {
  kdc = %[1]s:8888
 }
 HUB.TEST = {
  kdc = %[1]s:8888
 }
[domain_realm]
 .interop.test = INTEROP.TEST
%[3]s
`, p.ip, strings.Join(libdefaults, "\n"), strings.Join(sections, "\n")))
	require.NoError(t, err)

	return cfg
}

func (p *peer) converse(t *testing.T, args ...string) *conversation {
	t.Helper()

	c := &conversation{stderr: new(bytes.Buffer)}
	c.cmd = exec.CommandContext(t.Context(), "docker", append([]string{"exec", "-i", p.id, "gsspeer"}, args...)...) //nolint:gosec // The arguments are those of the tests.
	c.cmd.Stderr = c.stderr

	var err error

	c.in, err = c.cmd.StdinPipe()
	require.NoError(t, err)

	c.out, err = c.cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, c.cmd.Start())

	t.Cleanup(func() { _ = c.cmd.Wait() })

	return c
}

func (c *conversation) put(t *testing.T, token []byte) {
	t.Helper()

	_, err := c.in.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(token))), token...)) //nolint:gosec // A token is far shorter than 4 GiB.
	require.NoError(t, err)
}

func (c *conversation) get(t *testing.T) []byte {
	t.Helper()

	head := make([]byte, 4)
	if _, err := io.ReadFull(c.out, head); err != nil {
		_ = c.cmd.Wait()

		require.NoError(t, err, c.stderr.String())
	}

	token := make([]byte, binary.BigEndian.Uint32(head))
	_, err := io.ReadFull(c.out, token)
	require.NoError(t, err)

	return token
}

func (p *peer) initiate(t *testing.T, cl *client.Client, opts ...spnego.KRB5TokenOption) string {
	t.Helper()

	c, s := p.initiateContext(t, cl, []string{"accept"}, opts...)

	if p.withoutMessages {
		require.NoError(t, c.cmd.Wait(), c.stderr.String())

		return strings.TrimSpace(c.stderr.String())
	}

	session, err := s.NewSecurityLayerSession(gssapi.SecurityLayerConfidentiality, 0)
	require.NoError(t, err)

	return c.exchange(t, session)
}

func (p *peer) initiateContext(t *testing.T, cl *client.Client, args []string, opts ...spnego.KRB5TokenOption) (*conversation, *spnego.SPNEGO) {
	t.Helper()

	c := p.converse(t, args...)
	s := spnego.SPNEGOClient(cl, servicePrincipal, append(opts, p.initiator...)...)

	token, err := s.InitSecContext()
	require.NoError(t, err)

	b, err := token.Marshal()
	require.NoError(t, err)

	c.put(t, b)
	require.NoError(t, s.VerifyMutual(c.get(t)))

	return c, s
}

func (c *conversation) exchange(t *testing.T, session *gssapi.SecurityLayerSession) string {
	t.Helper()

	b, err := session.Wrap([]byte("hello"))
	require.NoError(t, err)

	c.put(t, b)

	b, err = session.Unwrap(c.get(t))
	require.NoError(t, err)
	require.NoError(t, c.cmd.Wait(), c.stderr.String())

	return string(b)
}

func (p *peer) allowETypes(t *testing.T, etype string) {
	t.Helper()

	if p.limitsETypes {
		p.setEType(t, etype)

		return
	}

	p.exec(t, "", "sh", "-c", "[ ! -f /var/krb5/krb5.orig ] || cat /var/krb5/krb5.orig > /etc/krb5.conf")
}

func (p *peer) acceptContext(t *testing.T, args []string, settings ...func(*service.Settings)) *accepted {
	t.Helper()

	return acceptFrom(t, p.converse(t, args...), p.keytab(t, "service"), args[1] == "krb5", append(append(settings, service.AcceptPACWithoutLogonInfo(!p.pac)), p.acceptor...)...)
}

func acceptFrom(t *testing.T, c *conversation, kt *keytab.Keytab, raw bool, settings ...func(*service.Settings)) *accepted {
	t.Helper()

	a, reply := acceptToken(t, kt, c.get(t), raw, settings...)
	a.conversation = c

	if a.err == nil {
		c.put(t, reply)
	}

	return a
}

func acceptToken(t *testing.T, kt *keytab.Keytab, have []byte, raw bool, settings ...func(*service.Settings)) (a *accepted, reply []byte) {
	t.Helper()

	var st spnego.SPNEGOToken

	if raw {
		st = spnego.SPNEGOToken{Init: true, NegTokenInit: spnego.NegTokenInit{MechTypes: []asn1.ObjectIdentifier{gssapi.OIDKRB5.OID()}, MechTokenBytes: have}}
	} else {
		require.NoError(t, st.Unmarshal(have))
	}

	ok, ctx, status := spnego.SPNEGOService(kt, settings...).AcceptSecContext(&st)
	if !ok {
		return &accepted{err: status}, nil
	}

	reply, err := st.ResponseToken()
	require.NoError(t, err)

	var resp spnego.NegTokenResp
	require.NoError(t, resp.Unmarshal(reply))

	if raw {
		reply = resp.ResponseToken
	}

	creds, ok := ctx.Value(spnego.CTXKey).(*credentials.Credentials)
	require.True(t, ok)

	a = &accepted{creds: creds}
	a.key, a.send, a.receive, a.acceptorSubkey = contextState(t, kt, st.NegTokenInit.MechTokenBytes, resp.ResponseToken)

	return a, reply
}

func (p *peer) accept(t *testing.T, etype string, args []string, settings ...func(*service.Settings)) *credentials.Credentials {
	t.Helper()

	p.setEType(t, etype)

	c := p.acceptContext(t, args, settings...)
	require.NoError(t, c.err)

	creds := c.creds

	if p.withoutMessages {
		require.NoError(t, c.cmd.Wait(), c.stderr.String())
		assert.Contains(t, c.stderr.String(), "goodbye")

		return creds
	}

	session := p.acceptorSession(t, c, gssapi.SecurityLayerConfidentiality)

	b, err := session.Unwrap(c.get(t))
	require.NoError(t, err)
	assert.Equal(t, "hello", string(b))

	b, err = session.Wrap([]byte("goodbye"))
	require.NoError(t, err)

	c.put(t, b)
	require.NoError(t, c.cmd.Wait(), c.stderr.String())
	assert.Contains(t, c.stderr.String(), "goodbye")

	return creds
}

func (p *peer) setEType(t *testing.T, etype string) {
	t.Helper()

	p.exec(t, "", "sh", "-c", `
[ -f /var/krb5/krb5.orig ] || cp /etc/krb5.conf /var/krb5/krb5.orig
sed "s/^\[libdefaults\]/&\n default_tkt_enctypes = $1\n default_tgs_enctypes = $1\n permitted_enctypes = $1\n default_etypes = $1/" /var/krb5/krb5.orig > /tmp/krb5.conf
cat /tmp/krb5.conf > /etc/krb5.conf`, "sh", etype)

	p.exec(t, "Passw0rd-user\n", "sh", "-c", "if command -v kinit.heimdal; then kinit.heimdal -f --password-file=STDIN user; else kinit -f user; fi")
}

func contextState(t *testing.T, kt *keytab.Keytab, request, reply []byte) (key types.EncryptionKey, send, receive uint64, acceptorSubkey bool) {
	t.Helper()

	var req, rep spnego.KRB5Token
	require.NoError(t, req.Unmarshal(request))
	require.NoError(t, rep.Unmarshal(reply))

	require.NoError(t, req.APReq.Ticket.DecryptEncPart(kt, nil))
	require.NoError(t, req.APReq.DecryptAuthenticator(req.APReq.Ticket.DecryptedEncPart.Key))

	plain, err := crypto.DecryptEncPart(rep.APRep.EncPart, req.APReq.Ticket.DecryptedEncPart.Key, keyusage.AP_REP_ENCPART)
	require.NoError(t, err)

	var enc messages.EncAPRepPart
	require.NoError(t, enc.Unmarshal(plain))

	send = uint64(uint32(enc.SequenceNumber))                   //nolint:gosec // RFC 4120 Section 5.5.1 has 32 bits.
	receive = uint64(uint32(req.APReq.Authenticator.SeqNumber)) //nolint:gosec // RFC 4120 Section 5.5.1 has 32 bits.

	return contextKey(req.APReq, enc), send, receive, len(enc.Subkey.KeyValue) > 0
}

func (p *peer) acceptorSession(t *testing.T, a *accepted, layer gssapi.SecurityLayer) *gssapi.SecurityLayerSession {
	t.Helper()

	opts := []gssapi.SecurityLayerOption{gssapi.InitialSendSequenceNumber(a.send), gssapi.InitialReceiveSequenceNumber(a.receive), gssapi.AllowReplayableIntegrity()}
	if a.acceptorSubkey {
		opts = append(opts, gssapi.AcceptorSubkey())
	}

	session, err := gssapi.NewSecurityLayerSession(a.key, layer, false, 0, append(opts, p.acceptorLayer...)...)
	require.NoError(t, err)

	return session
}

func contextKey(req messages.APReq, enc messages.EncAPRepPart) types.EncryptionKey {
	switch {
	case len(enc.Subkey.KeyValue) > 0:
		return enc.Subkey
	case len(req.Authenticator.SubKey.KeyValue) > 0:
		return req.Authenticator.SubKey
	default:
		return req.Ticket.DecryptedEncPart.Key
	}
}

func initiateToken(t *testing.T, cl *client.Client, kt *keytab.Keytab, spn string, exchange func(token []byte) []byte, opts ...spnego.KRB5TokenOption) *initiated {
	t.Helper()

	s := spnego.SPNEGOClient(cl, spn, append(opts, spnegoMutual)...)

	token, err := s.InitSecContext()
	require.NoError(t, err)

	st, ok := token.(*spnego.SPNEGOToken)
	require.True(t, ok)

	reply := exchange(st.NegTokenInit.MechTokenBytes)
	resp := spnego.NegTokenResp{NegState: asn1.Enumerated(spnego.NegStateAcceptCompleted), SupportedMech: gssapi.OIDKRB5.OID(), ResponseToken: reply}

	b, err := resp.Marshal()
	require.NoError(t, err)
	require.NoError(t, s.VerifyMutual(b))

	i := new(initiated)
	i.key, i.receive, i.send, i.acceptorSubkey = contextState(t, kt, st.NegTokenInit.MechTokenBytes, reply)

	return i
}

func (i *initiated) session(t *testing.T, layer gssapi.SecurityLayer, maxBufferSize int, used uint64) *gssapi.SecurityLayerSession {
	t.Helper()

	opts := []gssapi.SecurityLayerOption{gssapi.InitialSendSequenceNumber(i.send + used), gssapi.InitialReceiveSequenceNumber(i.receive + used), gssapi.AllowReplayableIntegrity()}
	if i.acceptorSubkey {
		opts = append(opts, gssapi.AcceptorSubkey())
	}

	session, err := gssapi.NewSecurityLayerSession(i.key, layer, true, maxBufferSize, opts...)
	require.NoError(t, err)

	return session
}

func (p *peer) listen(t *testing.T) (listener net.Listener, address string) {
	t.Helper()

	gateway := docker(t, "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.Gateway}}{{end}}", p.id)

	listener, err := new(net.ListenConfig).Listen(t.Context(), "tcp", net.JoinHostPort(gateway, "0"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	_, port, err := net.SplitHostPort(listener.Addr().String())
	require.NoError(t, err)

	return listener, net.JoinHostPort("web.interop.test", port)
}
