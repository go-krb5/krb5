// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

//nolint:goconst,gosec // These are tests, although other packages run them.
package suite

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

// Implementation is what the shared tests have to know about a peer. By default it does everything that isn't named here.
type Implementation struct {
	// Name is that of its directory and its image.
	Name string

	// ETypes are the encryption types that both it and this library have.
	ETypes []string

	// KDC is set if the KDC in the image is one of its own, rather than that of MIT krb5.
	KDC bool

	// FAST is set if its KDC protects its exchanges with it.
	FAST bool

	// NonconformingFAST is set if its KDC doesn't follow RFC 6113 with it, which a client has to accept.
	NonconformingFAST bool

	// SPAKE is set if it has KDCs on the ports 8889 and 8890 which a client can only prove its key to with SPAKE. The
	// second one sends its challenge first.
	SPAKE bool

	// PKINIT is set if its KDC accepts certificates.
	PKINIT bool

	// AnonymousPKINIT is set if its KDC gives tickets to anonymous clients.
	AnonymousPKINIT bool

	// PKINITCurves is set if its KDC has elliptic curves, for the key exchange and for certificates.
	PKINITCurves bool

	// PKINITGroups is set if its KDC has the group with 4096 bits, and asks for another than that with 1024 bits.
	PKINITGroups bool

	// PKINITKeyDerivation is set if its KDC has the functions of RFC 8636.
	PKINITKeyDerivation bool

	// Passwords is set if its KDC has a service which changes passwords.
	Passwords bool

	// CCache is set if it has a program which writes a credential cache.
	CCache bool

	// Aliases is set if its KDC has the principal alias, which is another name of user.
	Aliases bool

	// Transited is set if its KDC has the realms FAR.TEST and HUB.TEST too.
	Transited bool

	// S4U2Self and S4U2Proxy are set if its KDC lets a service impersonate users.
	S4U2Self  bool
	S4U2Proxy bool

	// PAC is set if its tickets say who the user is in a Windows domain.
	PAC bool

	// PasswordOverUDP is set if its service for passwords only listens on UDP.
	PasswordOverUDP bool

	// MechListMIC is set if its service answers a checksum over the list of mechanisms with its own.
	MechListMIC bool

	// StartsAtZero is set if its sequence numbers start at 0 without mutual authentication.
	StartsAtZero bool

	// LimitsETypes is set if it only takes the encryption types in its configuration.
	LimitsETypes bool

	// The next ones are set if it lacks what they name.
	WithoutDelegation     bool
	WithoutMessages       bool
	WithoutLegacyMessages bool
	WithoutChannelBinding bool
	WithoutCache          bool
	WithoutUserToUser     bool
	WithoutForwarded      bool
	WithoutMICs           bool
	WithoutAcceptor       bool
	WithoutIntegrityOnly  bool

	// The next ones are set if its service accepts what they name, but does nothing with it.
	IgnoresDelegation bool
	IgnoresBindings   bool
	IgnoresReplays    bool

	// Reports is what its service says about the client, if that isn't the name of the client.
	Reports string

	// Refusal is the error of its KDC for a wrong password, if that isn't KDC_ERR_PREAUTH_FAILED.
	Refusal string

	// ChangesRenewal is set if a renewed ticket has another end of renewals and time of the login.
	ChangesRenewal bool

	// LongMIC is set if its signatures with triple DES are too long.
	LongMIC bool

	// BindingAddressType is the type of the addresses in its channel bindings.
	BindingAddressType uint32

	// Application is set if it isn't tested as a peer of the GSS-API, as another one has the same library.
	Application bool

	// WebClient and WebServer are set if it has them. WebDelegates is set if its client always delegates, and
	// WebDelegation if its client and server can.
	WebClient     bool
	WebServer     bool
	WebDelegates  bool
	WebDelegation bool

	// Initiator are the options that a client of its service needs, and Subkey those that it needs with a subkey.
	Initiator []spnego.KRB5TokenOption
	Subkey    []spnego.KRB5TokenOption

	// Acceptor are the settings that a service for its client needs, and AcceptorLayer those for its messages.
	Acceptor      []func(*service.Settings)
	AcceptorLayer []gssapi.SecurityLayerOption
}

// Peer is a container with an implementation.
type Peer struct {
	Implementation

	ID string
	IP string

	// Settings are those of the clients that the tests make.
	Settings []func(*client.Settings)
}

// Conversation is a program of the peer that reads and writes tokens with their length in front.
type Conversation struct {
	In     io.WriteCloser
	Out    io.Reader
	Stderr *bytes.Buffer
	Cmd    *exec.Cmd
}

// Initiated is a context that this library initiated.
type Initiated struct {
	key            types.EncryptionKey
	send           uint64
	receive        uint64
	acceptorSubkey bool
}

// Accepted is a context that this library accepted, or the error if it was refused.
type Accepted struct {
	*Conversation

	Err   error
	Creds *credentials.Credentials

	Key            types.EncryptionKey
	Send           uint64
	Receive        uint64
	AcceptorSubkey bool
}

// RFC 4121 Section 1 has the older encryption types keep the messages of RFC 1964 and RFC 4757.
func (i Implementation) messageETypes() []string {
	if !i.WithoutLegacyMessages {
		return i.ETypes
	}

	return slices.DeleteFunc(slices.Clone(i.ETypes), func(etype string) bool { return etype == RC4 || etype == DES3 })
}

// Start starts a container of the implementation, waits until it is ready, and removes it after the test. The options are
// those of docker run. It skips the test with -short, and otherwise fails if Docker or the image are missing.
func Start(t *testing.T, i Implementation, options ...string) *Peer {
	t.Helper()

	if testing.Short() {
		t.Skip("needs Docker, which is not used with -short")
	}

	crypto.RegisterDeprecatedDes3CbcSha1Kd()
	crypto.RegisterDeprecatedRC4HMAC()
	crypto.RegisterCamellia()

	images := cmp.Or(os.Getenv("INTEROP_IMAGES"), "go-krb5-interop")
	image := images + "-" + i.Name

	out, err := exec.CommandContext(t.Context(), "docker", "image", "inspect", image).CombinedOutput()
	require.NoError(t, err, "test/interop/%s/run.sh needs Docker, and builds the image %s: %s", i.Name, image, out)

	args := append([]string{"run", "-d", "--pull", "never", "--label", images, "--label", "interop.run=" + os.Getenv("INTEROP_RUN"), "--add-host", "web.interop.test:host-gateway"}, options...)
	p := &Peer{Implementation: i, ID: Docker(t, append(args, image)...)}
	t.Cleanup(func() { Docker(t, "rm", "-f", p.ID) })

	require.Eventually(t, func() bool {
		return strings.HasSuffix(Docker(t, "logs", p.ID), "ready")
	}, 90*time.Second, 500*time.Millisecond)

	p.IP = Docker(t, "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", p.ID)

	return p
}

// Docker runs docker, and returns its output.
func Docker(t *testing.T, args ...string) string {
	t.Helper()

	var stderr bytes.Buffer

	cmd := exec.Command("docker", args...)
	cmd.Stderr = &stderr

	out, err := cmd.Output()
	require.NoError(t, err, stderr.String())

	return strings.TrimSpace(string(out))
}

// Exec runs a command in the container, with the input.
func (p *Peer) Exec(t *testing.T, input string, args ...string) {
	t.Helper()

	cmd := exec.Command("docker", append([]string{"exec", "-i", p.ID}, args...)...)
	cmd.Stdin = strings.NewReader(input)

	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
}

// Config returns the configuration for the KDC in the container. The settings are lines of libdefaults, or whole sections.
func (p *Peer) Config(t *testing.T, settings ...string) *config.Config {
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
`, p.IP, strings.Join(libdefaults, "\n"), strings.Join(sections, "\n")))
	require.NoError(t, err)

	return cfg
}

// Converse runs gsspeer in the container.
func (p *Peer) Converse(t *testing.T, args ...string) *Conversation {
	t.Helper()

	c := &Conversation{Stderr: new(bytes.Buffer)}
	c.Cmd = exec.CommandContext(t.Context(), "docker", append([]string{"exec", "-i", p.ID, "gsspeer"}, args...)...)
	c.Cmd.Stderr = c.Stderr

	var err error

	c.In, err = c.Cmd.StdinPipe()
	require.NoError(t, err)

	c.Out, err = c.Cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, c.Cmd.Start())

	t.Cleanup(func() { _ = c.Cmd.Wait() })

	return c
}

// Put sends a token.
func (c *Conversation) Put(t *testing.T, token []byte) {
	t.Helper()

	_, err := c.In.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(token))), token...))
	require.NoError(t, err)
}

// Get receives a token.
func (c *Conversation) Get(t *testing.T) []byte {
	t.Helper()

	head := make([]byte, 4)
	if _, err := io.ReadFull(c.Out, head); err != nil {
		_ = c.Cmd.Wait()

		require.NoError(t, err, c.Stderr.String())
	}

	token := make([]byte, binary.BigEndian.Uint32(head))
	_, err := io.ReadFull(c.Out, token)
	require.NoError(t, err)

	return token
}

func (p *Peer) initiate(t *testing.T, cl *client.Client, opts ...spnego.KRB5TokenOption) string {
	t.Helper()

	c, s := p.InitiateContext(t, cl, []string{"accept"}, opts...)

	if p.WithoutMessages {
		require.NoError(t, c.Cmd.Wait(), c.Stderr.String())

		return strings.TrimSpace(c.Stderr.String())
	}

	session, err := s.NewSecurityLayerSession(gssapi.SecurityLayerConfidentiality, 0)
	require.NoError(t, err)

	return c.Exchange(t, session)
}

// InitiateContext establishes a context with the service of the peer, which gsspeer runs with the arguments.
func (p *Peer) InitiateContext(t *testing.T, cl *client.Client, args []string, opts ...spnego.KRB5TokenOption) (*Conversation, *spnego.SPNEGO) {
	t.Helper()

	c := p.Converse(t, args...)
	s := spnego.SPNEGOClient(cl, ServicePrincipal, append(opts, p.Initiator...)...)

	token, err := s.InitSecContext()
	require.NoError(t, err)

	b, err := token.Marshal()
	require.NoError(t, err)

	c.Put(t, b)
	require.NoError(t, s.VerifyMutual(c.Get(t)))

	return c, s
}

// Exchange sends an encrypted greeting and returns the reply.
func (c *Conversation) Exchange(t *testing.T, session *gssapi.SecurityLayerSession) string {
	t.Helper()

	b, err := session.Wrap([]byte("hello"))
	require.NoError(t, err)

	c.Put(t, b)

	b, err = session.Unwrap(c.Get(t))
	require.NoError(t, err)
	require.NoError(t, c.Cmd.Wait(), c.Stderr.String())

	return string(b)
}

func (p *Peer) allowETypes(t *testing.T, etype string) {
	t.Helper()

	if p.LimitsETypes {
		p.SetEType(t, etype)

		return
	}

	p.Exec(t, "", "sh", "-c", "[ ! -f /var/krb5/krb5.orig ] || cat /var/krb5/krb5.orig > /etc/krb5.conf")
}

func (p *Peer) acceptContext(t *testing.T, args []string, settings ...func(*service.Settings)) *Accepted {
	t.Helper()

	return AcceptFrom(t, p.Converse(t, args...), p.Keytab(t, "service"), args[1] == "krb5", append(append(settings, service.AcceptPACWithoutLogonInfo(!p.PAC)), p.Acceptor...)...)
}

// AcceptFrom takes the token which c sends for a service with the keytab, and answers it. The token has no SPNEGO if raw is set.
func AcceptFrom(t *testing.T, c *Conversation, kt *keytab.Keytab, raw bool, settings ...func(*service.Settings)) *Accepted {
	t.Helper()

	a, reply := AcceptToken(t, kt, c.Get(t), raw, settings...)
	a.Conversation = c

	if a.Err == nil {
		c.Put(t, reply)
	}

	return a
}

// AcceptToken is AcceptFrom for a token that arrived in another way. It returns the reply rather than sending it.
func AcceptToken(t *testing.T, kt *keytab.Keytab, have []byte, raw bool, settings ...func(*service.Settings)) (a *Accepted, reply []byte) {
	t.Helper()

	var st spnego.SPNEGOToken

	if raw {
		st = spnego.SPNEGOToken{Init: true, NegTokenInit: spnego.NegTokenInit{MechTypes: []asn1.ObjectIdentifier{gssapi.OIDKRB5.OID()}, MechTokenBytes: have}}
	} else {
		require.NoError(t, st.Unmarshal(have))
	}

	ok, ctx, status := spnego.SPNEGOService(kt, settings...).AcceptSecContext(&st)
	if !ok {
		return &Accepted{Err: status}, nil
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

	a = &Accepted{Creds: creds}
	a.Key, a.Send, a.Receive, a.AcceptorSubkey = contextState(t, kt, st.NegTokenInit.MechTokenBytes, resp.ResponseToken)

	return a, reply
}

func (p *Peer) accept(t *testing.T, etype string, args []string, settings ...func(*service.Settings)) *credentials.Credentials {
	t.Helper()

	p.SetEType(t, etype)

	c := p.acceptContext(t, args, settings...)
	require.NoError(t, c.Err)

	creds := c.Creds

	if p.WithoutMessages {
		require.NoError(t, c.Cmd.Wait(), c.Stderr.String())
		assert.Contains(t, c.Stderr.String(), "goodbye")

		return creds
	}

	session := p.AcceptorSession(t, c, gssapi.SecurityLayerConfidentiality)

	b, err := session.Unwrap(c.Get(t))
	require.NoError(t, err)
	assert.Equal(t, "hello", string(b))

	b, err = session.Wrap([]byte("goodbye"))
	require.NoError(t, err)

	c.Put(t, b)
	require.NoError(t, c.Cmd.Wait(), c.Stderr.String())
	assert.Contains(t, c.Stderr.String(), "goodbye")

	return creds
}

// SetEType has the peer only use the encryption type, and logs user in again.
func (p *Peer) SetEType(t *testing.T, etype string) {
	t.Helper()

	p.Exec(t, "", "sh", "-c", `
[ -f /var/krb5/krb5.orig ] || cp /etc/krb5.conf /var/krb5/krb5.orig
sed "s/^\[libdefaults\]/&\n default_tkt_enctypes = $1\n default_tgs_enctypes = $1\n permitted_enctypes = $1\n default_etypes = $1/" /var/krb5/krb5.orig > /tmp/krb5.conf
cat /tmp/krb5.conf > /etc/krb5.conf`, "sh", etype)

	p.Exec(t, "Passw0rd-user\n", "sh", "-c", "if command -v kinit.heimdal; then kinit.heimdal -f --password-file=STDIN user; else kinit -f user; fi")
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

	send = uint64(uint32(enc.SequenceNumber))
	receive = uint64(uint32(req.APReq.Authenticator.SeqNumber))

	return contextKey(req.APReq, enc), send, receive, len(enc.Subkey.KeyValue) > 0
}

// AcceptorSession returns the messages of the context for a service.
func (p *Peer) AcceptorSession(t *testing.T, a *Accepted, layer gssapi.SecurityLayer) *gssapi.SecurityLayerSession {
	t.Helper()

	opts := []gssapi.SecurityLayerOption{gssapi.InitialSendSequenceNumber(a.Send), gssapi.InitialReceiveSequenceNumber(a.Receive), gssapi.AllowReplayableIntegrity()}
	if a.AcceptorSubkey {
		opts = append(opts, gssapi.AcceptorSubkey())
	}

	session, err := gssapi.NewSecurityLayerSession(a.Key, layer, false, 0, append(opts, p.AcceptorLayer...)...)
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

// InitiateToken establishes a context without SPNEGO. The exchange sends a token to the service and returns its reply, and the keytab is
// that of the service, to read the keys in the two.
func InitiateToken(t *testing.T, cl *client.Client, kt *keytab.Keytab, spn string, exchange func(token []byte) []byte, opts ...spnego.KRB5TokenOption) *Initiated {
	t.Helper()

	s := spnego.SPNEGOClient(cl, spn, append(opts, Mutual)...)

	token, err := s.InitSecContext()
	require.NoError(t, err)

	st, ok := token.(*spnego.SPNEGOToken)
	require.True(t, ok)

	reply := exchange(st.NegTokenInit.MechTokenBytes)
	resp := spnego.NegTokenResp{NegState: asn1.Enumerated(spnego.NegStateAcceptCompleted), SupportedMech: gssapi.OIDKRB5.OID(), ResponseToken: reply}

	b, err := resp.Marshal()
	require.NoError(t, err)
	require.NoError(t, s.VerifyMutual(b))

	i := new(Initiated)
	i.key, i.receive, i.send, i.acceptorSubkey = contextState(t, kt, st.NegTokenInit.MechTokenBytes, reply)

	return i
}

// Session returns the messages of the context for a client. The number of messages that were sent before in each direction is used.
func (i *Initiated) Session(t *testing.T, layer gssapi.SecurityLayer, maxBufferSize int, used uint64) *gssapi.SecurityLayerSession {
	t.Helper()

	opts := []gssapi.SecurityLayerOption{gssapi.InitialSendSequenceNumber(i.send + used), gssapi.InitialReceiveSequenceNumber(i.receive + used), gssapi.AllowReplayableIntegrity()}
	if i.acceptorSubkey {
		opts = append(opts, gssapi.AcceptorSubkey())
	}

	session, err := gssapi.NewSecurityLayerSession(i.key, layer, true, maxBufferSize, opts...)
	require.NoError(t, err)

	return session
}

// Listen listens where the peer can reach it, at the returned address.
func (p *Peer) Listen(t *testing.T) (listener net.Listener, address string) {
	t.Helper()

	gateway := Docker(t, "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.Gateway}}{{end}}", p.ID)

	listener, err := new(net.ListenConfig).Listen(t.Context(), "tcp", net.JoinHostPort(gateway, "0"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	_, port, err := net.SplitHostPort(listener.Addr().String())
	require.NoError(t, err)

	return listener, net.JoinHostPort("web.interop.test", port)
}
