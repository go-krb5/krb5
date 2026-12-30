// SPDX-FileCopyrightText: 2019 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package spnego

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"

	"github.com/go-krb5/x/encoding/asn1"
	"github.com/go-krb5/x/identity"

	"github.com/go-krb5/krb5/client"
	"github.com/go-krb5/krb5/credentials"
	"github.com/go-krb5/krb5/gssapi"
	"github.com/go-krb5/krb5/keytab"
	"github.com/go-krb5/krb5/krberror"
	"github.com/go-krb5/krb5/service"
	"github.com/go-krb5/krb5/types"
)

// Client will negotiate authentication with a server using SPNEGO.
//
// ASVS v5.0.0-15.4.1 (L3 / NONE): the state of the negotiation has no lock, so unlike an [http.Client] it can't be used
// by several goroutines at once.
type Client struct {
	*http.Client
	krb5Client         *client.Client
	spn                string
	reqs               []*http.Request
	maxRedirects       int
	tokenOptions       []KRB5TokenOption
	autoChannelBinding bool
	legs               int
	exchange           *SPNEGO
	pending            *SPNEGO
	established        *SPNEGO
}

type redirectErr struct {
	reqTarget *http.Request
}

func (e redirectErr) Error() string {
	return fmt.Sprintf("redirect to %v", e.reqTarget.URL)
}

type teeReadCloser struct {
	io.Reader
	io.Closer
}

// NewClient returns a SPNEGO enabled HTTP client.
// Be careful when passing in the [http.Client] if it is being reused in multiple calls to this function.
// Ensure reuse of the provided [http.Client] is for the same user as a session cookie may have been added to
// [http.Client]'s cookie jar.
// Incorrect reuse of the provided [http.Client] could lead to access to the wrong user's session.
func NewClient(krb5Cl *client.Client, httpCl *http.Client, spn string, settings ...func(*Client)) *Client {
	if httpCl == nil {
		// ASVS v5.0.0-13.2.6 (L3 / PARTIAL): this client has no timeout, so give one that does.
		// ASVS v5.0.0-12.1.1 (L1 / FULL): the default of crypto/tls is TLS 1.2 or later, and it prefers TLS 1.3.
		// ASVS v5.0.0-12.3.2 (L2 / FULL): the default of net/http is to validate the certificate of the server.
		httpCl = &http.Client{}
	}
	// Add a cookie jar if there isn't one.
	if httpCl.Jar == nil {
		httpCl.Jar, _ = cookiejar.New(nil)
	}
	// Add a CheckRedirect function that will execute any functional already defined and then error with a redirectErr.
	f := httpCl.CheckRedirect
	httpCl.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if f != nil {
			err := f(req, via)
			if err != nil {
				return err
			}
		}

		return redirectErr{reqTarget: req}
	}

	c := &Client{
		Client:       httpCl,
		krb5Client:   krb5Cl,
		spn:          spn,
		maxRedirects: DefaultMaxRedirects,
	}

	for _, set := range settings {
		set(c)
	}

	if c.maxRedirects < 1 {
		c.maxRedirects = DefaultMaxRedirects
	}

	return c
}

// MaxRedirects configures the maximum number of redirects the SPNEGO client will follow. Values less than one
// configure the client with DefaultMaxRedirects.
//
// cl := NewClient(krb5Cl, httpCl, spn, MaxRedirects(20)).
func MaxRedirects(n int) func(*Client) {
	return func(c *Client) {
		c.maxRedirects = n
	}
}

// TokenOptions configures options applied to every AP_REQ the client creates.
//
// cl := NewClient(krb5Cl, httpCl, spn, TokenOptions(ChannelBinding(cb))).
//
// RFC9266 §4.1 (MUST / NONE): a tls-exporter binding should only be used for one authentication on a connection, which
// should be closed after it. The client uses the binding for every request and keeps the connection.
func TokenOptions(opts ...KRB5TokenOption) func(*Client) {
	return func(c *Client) {
		c.tokenOptions = append(c.tokenOptions, opts...)
	}
}

// ChannelBindingTLSServerEndPoint configures the client to derive a tls-server-end-point channel binding, as
// described by RFC 5929 Section 4, from the TLS state of the response that challenged it. This is what Microsoft's
// Extended Protection for Authentication requires and it needs no further configuration.
//
// Requests that are not over TLS, or whose peer sent no certificate, proceed without a channel binding: there is no
// channel to bind to. A binding configured explicitly through TokenOptions takes precedence over the derived one.
//
// A request that is over TLS but whose certificate yields no binding also proceeds without one, logging the reason
// through the krb5 client. RFC 5929 Section 4.1 leaves the binding undefined for a certificate whose signature
// algorithm has no single hash function, Ed25519 being the case in practice. This is a silent downgrade in both
// directions: against a service that requires a binding the request fails authentication with nothing in the response
// naming the certificate as the cause, and against a service that does not, the protection this option was enabled
// for is simply absent. Callers who need the guarantee rather than the attempt should derive the binding themselves
// with gssapi.NewChannelBindingTLSServerEndPoint, which reports the error, and pass it through TokenOptions.
//
// cl := NewClient(krb5Cl, httpCl, spn, ChannelBindingTLSServerEndPoint()).
//
// ASVS v5.0.0-12.3.5 (L3 / PARTIAL): authentication isn't bound to the TLS connection unless this is used, and can then
// be relayed.
// ASVS v5.0.0-16.5.3 (L2 / NONE): if the binding can't be made, the request is sent without one and this is only
// logged.
// RFC4559 §6 (INFO / PARTIAL): the hash of the certificate only secures the channel if this is used.
// RFC5929 §6 (RECOMMENDED / NONE): this uses tls-server-end-point rather than tls-unique, as Windows requires it.
// RFC5929 §6 (MAY / FULL): the type is configurable. Another one can be given with ChannelBinding.
func ChannelBindingTLSServerEndPoint() func(*Client) {
	return func(c *Client) {
		c.autoChannelBinding = true
	}
}

// Do is the SPNEGO enabled HTTP client's equivalent of the [http.Client]'s Do method.
func (c *Client) Do(req *http.Request) (resp *http.Response, err error) {
	// RFC4559 §6 (INFO / NONE): the data of the user should only be sent when authentication is complete. The body is
	// sent with every request, also with the first one that has no token.
	var body bytes.Buffer
	if req.Body != nil {
		// Use a tee reader to capture any body sent in case we have to replay it again.
		teeR := io.TeeReader(req.Body, &body)
		teeRC := teeReadCloser{teeR, req.Body}
		req.Body = teeRC
	}

	resp, err = c.Client.Do(req)
	if err != nil {
		if ue, ok := err.(*url.Error); ok {
			if e, ok := ue.Err.(redirectErr); ok {
				// Picked up a redirect.
				//
				// ASVS v5.0.0-14.2.3 (L2 / FULL): the token isn't sent on to the target of a redirect.
				e.reqTarget.Header.Del(HTTPHeaderAuthRequest)

				if rerr := c.checkRedirectHost(req, e.reqTarget); rerr != nil {
					c.endNegotiation()

					return resp, rerr
				}

				if verr := c.verifyAcceptor(resp); verr != nil {
					c.endNegotiation()

					return nil, verr
				}

				c.establish()

				c.reqs = append(c.reqs, e.reqTarget)
				if len(c.reqs) >= c.maxRedirects {
					c.reqs = c.reqs[:0]

					return resp, fmt.Errorf("stopped after %d redirects", c.maxRedirects)
				}

				if req.Body != nil {
					// Refresh the body reader so the body can be sent again.
					e.reqTarget.Body = io.NopCloser(&body)
				}

				// ASVS v5.0.0-15.3.2 (L2 / PARTIAL): redirects are followed by default, and to any host if no SPN is
				// configured. Refuse them with the CheckRedirect of the http.Client.
				// ASVS v5.0.0-12.2.1 (L1 / NONE): a redirect from HTTPS to HTTP is followed, with a new token and the
				// body of the request.
				return c.Do(e.reqTarget)
			}
		}

		// The target may never have seen the last token, so a later response says nothing about this exchange.
		c.endNegotiation()

		return resp, err
	}

	// RFC4559 §6 (MUST / NONE): a challenge is also answered through a proxy that does not send the header
	// Proxy-Support with the value Session-Based-Authentication, which is not checked.
	token, challenged, cerr := negotiateChallenge(resp)
	if cerr != nil {
		c.endNegotiation()

		return resp, cerr
	}

	if challenged {
		send, nerr := c.nextNegotiationLeg(req, resp, token)
		if nerr != nil {
			c.endNegotiation()

			return resp, nerr
		}

		// RFC4559 §4.2 (INFO / FULL): the request is sent again with a token when it was challenged.
		// RFC7235 §3.1 (MAY / FULL): the request is sent again with a token when it was challenged.
		if send {
			if req.Body != nil {
				// Refresh the body reader so the body can be sent again.
				req.Body = io.NopCloser(&body)
			}

			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()

			// ASVS v5.0.0-12.2.1 (L1 / NONE): a challenge is also answered over HTTP, so only request URLs with HTTPS.
			return c.Do(req)
		}
	}

	return c.completeNegotiation(resp, challenged)
}

func (c *Client) completeNegotiation(resp *http.Response, challenged bool) (*http.Response, error) {
	defer c.endNegotiation()

	if challenged {
		return resp, nil
	}

	if err := c.verifyAcceptor(resp); err != nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()

		return nil, err
	}

	// Where the acceptor has not proved it holds the context, with an AP-REP or a mechListMIC, the status is the only
	// sign the target accepted the context the client offered, and an error answering the new token, say a 500 after
	// the target challenged again, is no such sign. The context already established is kept rather than replaced with
	// one the target may never have set up.
	//
	// RFC4559 §4.2 (INFO / PARTIAL): only a 2xx status is a success. A redirect is taken for one as well.
	if (c.pending != nil && c.pending.acceptorReplied) || resp.StatusCode < http.StatusBadRequest {
		c.establish()
	}

	return resp, nil
}

func (c *Client) establish() {
	if c.pending != nil {
		c.established, c.pending = c.pending, nil
	}
}

// NewSecurityLayerSession returns a session that protects messages with the Kerberos context the client established
// in the most recent exchange the target accepted, as SPNEGO.NewSecurityLayerSession describes. A protocol that
// encrypts its messages after authenticating, such as the MS-WSMV message encryption WinRM uses, calls it once
// after the request that authenticated and uses the one session for every message over that context; a second
// session over the same context would start again from the same sequence numbers, which the target rejects.
//
// It returns an error where no exchange has been accepted. The context is replaced whenever the client
// authenticates again, so a caller that issues requests concurrently cannot tell which context a session protects
// messages with.
func (c *Client) NewSecurityLayerSession(layer gssapi.SecurityLayer, maxBufferSize int, opts ...gssapi.SecurityLayerOption) (*gssapi.SecurityLayerSession, error) {
	// RFC4178 §3.1 (MUST / FULL): messages can only be protected when the server has accepted the context.
	if c.established == nil {
		return nil, errors.New("spnego: the client has not established a context with the target")
	}

	return c.established.NewSecurityLayerSession(layer, maxBufferSize, opts...)
}

// ASVS v5.0.0-12.3.5 (L3 / FULL): with MutualAuthentication, a response is only returned if the server has proved its
// identity.
func (c *Client) verifyAcceptor(resp *http.Response) error {
	// RFC4559 §4.1 (INFO / PARTIAL): the token in the final response is only processed before the response is returned
	// if mutual authentication was asked for.
	// MS-SPNG §3.1.1 (MUST / FULL): if mutual authentication was asked for, a response from a server that does not
	// prove its identity is an error.
	if c.exchange == nil {
		return nil
	}

	var token []byte

	if resp != nil {
		var err error

		if token, _, err = negotiateHeader(resp); err != nil {
			return err
		}
	}

	if len(token) == 0 {
		return errors.New("spnego: the acceptor sent no negotiation token, so it has not proved who it is")
	}

	if err := c.exchange.VerifyMutual(token); err != nil {
		return err
	}

	c.exchange = nil

	return nil
}

// ASVS v5.0.0-15.3.2 (L2 / FULL): with a configured SPN, a redirect to another host is refused.
func (c *Client) checkRedirectHost(from, to *http.Request) error {
	if c.spn == "" || strings.EqualFold(from.URL.Hostname(), to.URL.Hostname()) {
		return nil
	}

	return fmt.Errorf("stopped at the redirect from %s to %s: the service principal name %s the client is configured with does not name the redirect target", from.URL.Hostname(), to.URL.Hostname(), c.spn)
}

func (c *Client) nextNegotiationLeg(req *http.Request, resp *http.Response, token []byte) (bool, error) {
	// RFC7235 §3.1 (SHOULD / PARTIAL): a response with the same challenge again should be presented to the user. The
	// client tries four times, and then returns it together with an error.
	//
	// RFC7546 §3.8 (INFO / FULL): the loop goes on until it succeeds, fails or reaches this limit.
	if c.legs >= MaxNegotiationLegs {
		return false, fmt.Errorf("SPNEGO negotiation did not complete within %d legs", MaxNegotiationLegs)
	}

	c.legs++

	return c.negotiate(req, resp, token)
}

func (c *Client) endNegotiation() {
	c.reqs = c.reqs[:0]
	c.legs = 0
	c.exchange = nil
	c.pending = nil
}

func (c *Client) requestTokenOptions(resp *http.Response) []KRB5TokenOption {
	var opts []KRB5TokenOption

	if c.autoChannelBinding && resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		cb, err := gssapi.NewChannelBindingTLSServerEndPoint(resp.TLS.PeerCertificates[0])
		if err != nil && c.krb5Client != nil {
			c.krb5Client.Log("could not derive tls-server-end-point channel binding: %v", err)
		}

		if cb != nil {
			opts = append(opts, ChannelBinding(cb))
		}
	}

	return append(opts, c.tokenOptions...)
}

// Get is the SPNEGO enabled HTTP client's equivalent of the [http.Client]'s Get method.
func (c *Client) Get(url string) (resp *http.Response, err error) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}

	return c.Do(req)
}

// Post is the SPNEGO enabled HTTP client's equivalent of the [http.Client]'s Post method.
func (c *Client) Post(url, contentType string, body io.Reader) (resp *http.Response, err error) {
	req, err := http.NewRequest("POST", url, body)
	if err != nil {
		return nil, err
	}

	req.Header.Set("Content-Type", contentType)

	return c.Do(req)
}

// PostForm is the SPNEGO enabled HTTP client's equivalent of the [http.Client]'s PostForm method.
func (c *Client) PostForm(url string, data url.Values) (resp *http.Response, err error) {
	return c.Post(url, "application/x-www-form-urlencoded", strings.NewReader(data.Encode()))
}

// Head is the SPNEGO enabled HTTP client's equivalent of the [http.Client]'s Head method.
func (c *Client) Head(url string) (resp *http.Response, err error) {
	req, err := http.NewRequest("HEAD", url, nil)
	if err != nil {
		return nil, err
	}

	return c.Do(req)
}

func setRequestSPN(r *http.Request, canonicalize bool) (types.PrincipalName, error) {
	// RFC4559 §4.1 (INFO / FULL): the name of the service is HTTP and the name of the host.
	// MS-KILE §3.1.5.11 (MUST / FULL): the target name is an SPN, which is made here for the HTTP client when it is not
	// given.
	// MS-KILE §3.4.4 (MUST / FULL): the name of the server comes from the URL when the application gives none.
	h := strings.TrimSuffix(r.URL.Host, ".")

	// This if statement checks if the host includes a port number.
	if strings.LastIndex(r.URL.Host, ":") > strings.LastIndex(r.URL.Host, "]") {
		h, p, err := net.SplitHostPort(h)
		if err != nil {
			return types.PrincipalName{}, err
		}

		h = canonicalHost(h, canonicalize)

		r.Host = fmt.Sprintf("%s:%s", h, p)

		return types.NewServicePrincipalName("HTTP/" + h), nil
	}

	h = canonicalHost(h, canonicalize)
	r.Host = h

	return types.NewServicePrincipalName("HTTP/" + h), nil
}

// ASVS v5.0.0-12.3.5 (L3 / PARTIAL): with dns_canonicalize_hostname, the name in DNS, which can be spoofed, decides
// which service gets the ticket.
//
// RFC1964 §2.1.2 (INFO / PARTIAL): the host is looked up in DNS and put in lower case. A host that isn't found keeps
// its case, and a name of the form service@hostname isn't parsed.
func canonicalHost(h string, canonicalize bool) string {
	// RFC4120 §1.3 (MUST / NONE): insecure DNS must not be used to change the name of a host. This is done by default,
	// for compatibility with MIT krb5. Set dns_canonicalize_hostname to false to turn it off.
	// RFC4120 §1.3 (SHOULD / PARTIAL): a name should only be changed to lower case. That is done for the name from DNS,
	// but one that is used as it was given keeps its case.
	if canonicalize {
		// ASVS v5.0.0-13.2.6 (L3 / NONE): the lookup has no timeout of its own, and ignores the context of the request.
		// RFC4120 §6.2.1 (MUST / PARTIAL): the host name that DNS returns is changed to lower case. One that is not
		// looked up keeps its case.
		// RFC4120 §10 (INFO / PARTIAL): DNS must not be used to map the name of a host to another. It is by default,
		// like in MIT krb5, unless dns_canonicalize_hostname is set to false.
		if name, err := lookupCNAME(h); err == nil && name != "" {
			h = strings.ToLower(name)
		}
	}

	return strings.TrimSuffix(h, ".")
}

// RFC4752 §5 (SHOULD / PARTIAL): the name of a host should not come from an insecure directory. DNS is used unless
// dns_canonicalize_hostname is false.
func canonicalizeHostname(cl *client.Client) bool {
	if cl == nil || cl.Config == nil {
		// ASVS v5.0.0-12.3.5 (L3 / PARTIAL): without a configuration, the name in DNS is trusted.
		return true
	}

	return cl.Config.LibDefaults.DNSCanonicalizeHostname
}

func canonicalizeHostnameFallback(cl *client.Client) bool {
	return cl != nil && cl.Config != nil && cl.Config.LibDefaults.DNSCanonicalizeHostnameFallback
}

// SetSPNEGOHeader gets the service ticket and sets it as the SPNEGO authorization header on HTTP request object.
// To auto generate the SPN from the request object pass a null string "".
//
// RFC4559 §4.2 (INFO / FULL): the header can be set before there is a challenge.
func SetSPNEGOHeader(cl *client.Client, r *http.Request, spn string, opts ...KRB5TokenOption) error {
	_, err := setSPNEGOHeader(cl, r, spn, opts...)

	return err
}

func setSPNEGOHeader(cl *client.Client, r *http.Request, spn string, opts ...KRB5TokenOption) (*SPNEGO, error) {
	spn, err := requestSPN(cl, r, spn, opts...)
	if err != nil {
		return nil, err
	}

	cl.Log("using SPN %s", spn)
	s := SPNEGOClient(cl, spn, opts...)

	if err = s.AcquireCred(); err != nil {
		return nil, fmt.Errorf("could not acquire client credential: %w", err)
	}

	st, err := s.InitSecContext()
	if err != nil {
		return nil, fmt.Errorf("could not initialize context: %w", err)
	}

	nb, err := st.Marshal()
	if err != nil {
		return nil, krberror.Errorf(err, krberror.EncodingError, "could not marshal SPNEGO")
	}

	// ASVS v5.0.0-4.2.5 (L3 / NONE): a ticket with many groups can make the header longer than servers accept, which
	// isn't checked.
	// ASVS v5.0.0-14.2.1 (L1 / FULL): the token is sent in a header and not in the URL.
	// RFC4559 §4.2 (INFO / FULL): the token is encoded with base64 after the scheme.
	// RFC7235 §4.2 (INFO / FULL): the credentials are the scheme and the token.
	hs := "Negotiate " + base64.StdEncoding.EncodeToString(nb)
	// RFC7546 §3.3 (INFO / FULL): the token is sent to the acceptor.
	r.Header.Set(HTTPHeaderAuthRequest, hs)

	return s, nil
}

// Service side functionality //.

type ctxKey string

// CTXKey is the Credentials Context Key for spnego.
const CTXKey ctxKey = credentialsKey

// SPNEGOKRB5Authenticate is a Kerberos SPNEGO authentication HTTP handler wrapper.
//
// ASVS v5.0.0-12.2.1 (L1 / SCOPE): this accepts tokens over HTTP too, so only serve it with TLS.
// ASVS v5.0.0-14.3.2 (L2 / SCOPE): set Cache-Control: no-store for sensitive responses in the wrapped handler.
// ASVS v5.0.0-3.5.1 (L1 / SCOPE): a browser can authenticate a request from another site, so refuse these, such as with
// [http.CrossOriginProtection].
// ASVS v5.0.0-3.5.3 (L1 / SCOPE): this accepts every method, so don't change anything with a GET request.
// ASVS v5.0.0-6.3.1 (L1 / SCOPE): there is no limit for failed attempts. Limit them before this.
// ASVS v5.0.0-2.4.1 (L2 / SCOPE): each token costs decryption and an entry in the replay cache, so limit the rate of
// requests.
// RFC7235 §6.1 (INFO / NONE): the server has to ensure that the connection is secured. It is not checked whether it has
// TLS.
func SPNEGOKRB5Authenticate(inner http.Handler, kt *keytab.Keytab, settings ...func(*service.Settings)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var spnego *SPNEGO

		// ASVS v5.0.0-4.1.3 (L2 / FULL): the address is that of the connection, and not from a header that the client
		// can set.
		// ASVS v5.0.0-15.3.4 (L2 / SCOPE): behind a proxy, set RemoteAddr to the address of the user in an earlier
		// handler.
		h, err := types.GetHostAddress(r.RemoteAddr)
		if err == nil {
			o := append([]func(*service.Settings){service.ClientAddress(h)}, settings...)
			spnego = SPNEGOService(kt, o...)
		} else {
			spnego = SPNEGOService(kt, settings...)
			spnego.Log("%s - SPNEGO could not parse client address: %v", r.RemoteAddr, err)
		}

		// Check if there is a session manager and if there is an already established session for this client.
		//
		// ASVS v5.0.0-7.2.1 (L1 / FULL): the session is looked up by the server for each request.
		id, err := getSessionCredentials(spnego, r)
		// ASVS v5.0.0-7.3.2 (L2 / NONE): Expired isn't checked, so a session is accepted after the ticket has ended,
		// for as long as the session manager returns it.
		if err == nil && id.Authenticated() {
			// There is an established session so bypass auth and serve.
			spnego.Log("%s - SPNEGO request served under session %s", r.RemoteAddr, id.SessionID())
			inner.ServeHTTP(w, identity.AddToHTTPRequestContext(&id, r))

			return
		}

		st, err := getAuthorizationNegotiationHeaderAsSPNEGOToken(spnego, r, w)
		if st == nil || err != nil {
			// response to client and logging handled in function above so just return.
			return
		}

		// Validate the context token.
		//
		// ASVS v5.0.0-9.1.1 (L1 / FULL): the token is verified before the identity in it is used.
		//
		// RFC7546 §3.5 (INFO / FULL): success, a further leg and failure each have an answer of their own.
		authed, ctx, status := spnego.AcceptSecContext(st)
		if status.Code != gssapi.StatusComplete && status.Code != gssapi.StatusContinueNeeded {
			// ASVS v5.0.0-16.3.1 (L2 / PARTIAL): a refused attempt is logged with its reason, if a logger is set.
			spnegoResponseReject(spnego, w, r, "%s - SPNEGO validation error: %v", r.RemoteAddr, status)
			return
		}

		if status.Code == gssapi.StatusContinueNeeded {
			spnegoNegotiateKRB5MechType(spnego, w, r, "%s - SPNEGO GSS-API continue needed", r.RemoteAddr)
			return
		}

		if authed {
			// Authentication successful; get user's credentials from the context.
			id := ctx.Value(CTXKey).(*credentials.Credentials)
			// Create a new session if a session manager has been configured.
			err = newSession(spnego, r, w, id)
			if err != nil {
				return
			}

			// ASVS v5.0.0-16.3.1 (L2 / PARTIAL): a successful attempt is logged with the user and address, if a logger
			// is set.
			if err = spnegoResponseAcceptCompleted(spnego, st, w, "%s %s@%s - SPNEGO authentication succeeded", r.RemoteAddr, id.UserName(), id.Domain()); err != nil {
				return
			}
			// Add the identity to the context and serve the inner/wrapped handler.
			//
			// RFC7235 §6.3 (INFO / NONE): the wrapped handler can read the header with the credentials. The replay
			// cache of this process refuses the token in it if it is sent again.
			inner.ServeHTTP(w, identity.AddToHTTPRequestContext(id, r))

			return
		}
		// If we get to here we have not authenticationed so just reject.
		//
		// ASVS v5.0.0-16.5.3 (L2 / FULL): whatever isn't authenticated is refused.
		spnegoResponseReject(spnego, w, r, "%s - SPNEGO Kerberos authentication failed", r.RemoteAddr)
	})
}

func getAuthorizationNegotiationHeaderAsSPNEGOToken(spnego *SPNEGO, r *http.Request, w http.ResponseWriter) (*SPNEGOToken, error) {
	// RFC7235 §2.1 (INFO / PARTIAL): the case of the scheme should not matter, but only Negotiate with this case is
	// accepted. More than one space after it is refused too.
	s := strings.SplitN(r.Header.Get(HTTPHeaderAuthRequest), " ", 2)
	if len(s) != 2 || s[0] != HTTPHeaderAuthResponseValueKey {
		// No Authorization header set so return 401 with WWW-Authenticate Negotiate header.
		//
		// RFC4559 §4.1 (INFO / FULL): the first challenge has no token.
		spnegoUnauthorized(spnego, w, r, HTTPHeaderAuthResponseValueKey)

		return nil, errors.New("client did not provide a negotiation authorization header")
	}

	// Decode the header into an SPNEGO context token.
	//
	// ASVS v5.0.0-1.1.1 (L2 / FULL): the value is decoded once, before it is processed.
	b, err := base64.StdEncoding.DecodeString(s[1])
	if err != nil {
		err = fmt.Errorf("error in base64 decoding negotiation header: %w", err)
		spnegoNegotiateKRB5MechType(spnego, w, r, "%s - SPNEGO %v", r.RemoteAddr, err)

		return nil, err
	}

	var st SPNEGOToken

	err = st.Unmarshal(b)
	if err != nil {
		// Check if this is a raw KRB5 context token - issue #347.
		var k5t KRB5Token
		if k5t.Unmarshal(b) != nil {
			err = fmt.Errorf("error in unmarshalling SPNEGO token: %w", err)
			spnegoNegotiateKRB5MechType(spnego, w, r, "%s - SPNEGO %v", r.RemoteAddr, err)

			return nil, err
		}
		// Wrap it into an SPNEGO context token.
		st.rawKRB5 = true
		st.Init = true
		st.NegTokenInit = NegTokenInit{
			MechTypes:      []asn1.ObjectIdentifier{k5t.OID},
			MechTokenBytes: b,
		}
	}

	return &st, nil
}

func getSessionCredentials(spnego *SPNEGO, r *http.Request) (credentials.Credentials, error) {
	var creds credentials.Credentials
	// Check if there is a session manager and if there is an already established session for this client.
	if sm := spnego.serviceSettings.SessionManager(); sm != nil {
		cb, err := sm.Get(r, credentialsKey)
		if err != nil || cb == nil || len(cb) < 1 {
			return creds, fmt.Errorf("%s - SPNEGO error getting session and credentials for request: %w", r.RemoteAddr, err)
		}

		err = creds.Unmarshal(cb)
		if err != nil {
			return creds, fmt.Errorf("%s - SPNEGO credentials malformed in session: %w", r.RemoteAddr, err)
		}

		return creds, nil
	}

	return creds, errors.New("no session manager configured")
}

// ASVS v5.0.0-7.2.4 (L1 / PARTIAL): each authentication makes a new session, but the session manager isn't asked to end
// the earlier one, so its New method has to.
// ASVS v5.0.0-7.6.2 (L2 / SCOPE): a browser can authenticate by itself, so have the user act before the first session
// if that matters.
func newSession(spnego *SPNEGO, r *http.Request, w http.ResponseWriter, id *credentials.Credentials) error {
	if sm := spnego.serviceSettings.SessionManager(); sm != nil {
		// create new session.
		idb, err := id.Marshal()
		if err != nil {
			spnegoInternalServerError(spnego, w, "SPNEGO could not marshal credentials to add to the session: %v", err)
			return err
		}

		err = sm.New(w, r, credentialsKey, idb)
		if err != nil {
			spnegoInternalServerError(spnego, w, "SPNEGO could not create new session: %v", err)
			return err
		}

		// ASVS v5.0.0-16.2.5 (L2 / NONE): the session identifier is logged in full, here and for each request with the
		// session.
		spnego.Log("%s %s@%s - SPNEGO new session (%s) created", r.RemoteAddr, id.UserName(), id.Domain(), id.SessionID())
	}

	return nil
}

// Log and respond to client for error conditions.

func spnegoUnauthorized(s *SPNEGO, w http.ResponseWriter, r *http.Request, header string) {
	// RFC7235 §3.1 (MUST / FULL): every response with the status 401 has a challenge.
	// RFC7235 §4.1 (MUST / FULL): every response with the status 401 has a challenge.
	w.Header().Set(HTTPHeaderAuthResponse, header)

	if h := s.serviceSettings.UnauthorizedHandler(); h != nil {
		h.ServeHTTP(w, r)

		return
	}

	// ASVS v5.0.0-3.4.4 (L2 / FULL): http.Error sets X-Content-Type-Options: nosniff.
	// ASVS v5.0.0-4.1.1 (L1 / FULL): http.Error sets a Content-Type of plain text with its charset.
	// ASVS v5.0.0-16.5.1 (L2 / FULL): the client only gets a generic message, and the reason is only logged.
	// RFC7235 §2.1 (SHOULD / FULL): missing, invalid and partial credentials are all answered with the status 401. A
	// handler set with UnauthorizedHandler has to send it itself.
	http.Error(w, UnauthorizedMsg, http.StatusUnauthorized)
}

func spnegoNegotiateKRB5MechType(s *SPNEGO, w http.ResponseWriter, r *http.Request, format string, v ...any) {
	s.Log(format, v...)
	spnegoUnauthorized(s, w, r, spnegoNegTokenRespIncompleteKRB5)
}

func spnegoResponseReject(s *SPNEGO, w http.ResponseWriter, r *http.Request, format string, v ...any) {
	s.Log(format, v...)
	// RFC4178 §3.1 (MAY / FULL): a token with the state reject is sent when the negotiation fails.
	// RFC4178 §3.2 (MAY / FULL): a token with the state reject is sent when the negotiation fails.
	spnegoUnauthorized(s, w, r, spnegoNegTokenRespReject)
}

func spnegoResponseAcceptCompleted(s *SPNEGO, st *SPNEGOToken, w http.ResponseWriter, format string, v ...any) error {
	h, err := spnegoAcceptCompletedHeader(s, st)
	if err != nil {
		spnegoInternalServerError(s, w, "SPNEGO could not build the accept-completed response: %v", err)

		return err
	}

	s.Log(format, v...)

	// RFC4559 §4.1 (INFO / FULL): the final token is sent with the response of the wrapped handler.
	// RFC7235 §4.1 (MAY / FULL): the header is also sent with a response that is not a challenge.
	if h != "" {
		// RFC7546 §3.6 (INFO / FULL): the token is sent to the initiator.
		w.Header().Set(HTTPHeaderAuthResponse, h)
	}

	return nil
}

// RFC4178 §4.2.2 (MUST / PARTIAL): the mechanism in the reply is always the standard OID of Kerberos, also if the
// initiator only offered the one of Windows 2000. It is in the reply to a later token too, although it is only for the
// first one.
// MS-SPNG §3.2.5 (MUST / NONE): the OID of Windows 2000 has to be answered with the same one. The standard OID is
// always sent.
// MS-SPNG §6 (INFO / NONE): Windows clients fail if their preferred OID of Windows 2000 is answered with the standard
// one, which this does.
func spnegoAcceptCompletedHeader(s *SPNEGO, st *SPNEGOToken) (string, error) {
	rep, err := acceptorAPRep(st.verifiedMechToken())
	if err != nil {
		return "", err
	}

	if st.rawKRB5 {
		if len(rep) == 0 {
			return "", nil
		}

		return HTTPHeaderAuthResponseValueKey + " " + base64.StdEncoding.EncodeToString(rep), nil
	}

	mic := s.MechListMIC()
	if len(mic) == 0 && len(rep) == 0 {
		return spnegoNegTokenRespKRBAcceptCompleted, nil
	}

	// RFC4178 §3.2 (MUST / FULL): the AP-REP is in the reply.
	nt := NegTokenResp{
		NegState:      asn1.Enumerated(NegStateAcceptCompleted),
		SupportedMech: gssapi.OIDKRB5.OID(),
		ResponseToken: rep,
		MechListMIC:   mic,
	}

	b, err := nt.Marshal()
	if err != nil {
		return "", err
	}

	return HTTPHeaderAuthResponseValueKey + " " + base64.StdEncoding.EncodeToString(b), nil
}

func spnegoInternalServerError(s *SPNEGO, w http.ResponseWriter, format string, v ...any) {
	s.Log(format, v...)
	// ASVS v5.0.0-3.4.4 (L2 / FULL): http.Error sets X-Content-Type-Options: nosniff.
	// ASVS v5.0.0-4.1.1 (L1 / FULL): http.Error sets a Content-Type of plain text with its charset.
	// ASVS v5.0.0-16.5.1 (L2 / FULL): the client only gets a generic message, and the error is only logged.
	http.Error(w, "Internal Server Error", http.StatusInternalServerError)
}
