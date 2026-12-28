// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

//nolint:goconst,gosec // These are tests, although other packages run them.
package suite

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/x/identity"

	"github.com/go-krb5/krb5/credentials"
	"github.com/go-krb5/krb5/gssapi"
	"github.com/go-krb5/krb5/service"
	"github.com/go-krb5/krb5/spnego"
)

// RFC 4559 Section 4 and RFC 5929 Section 4.
func testWebClient(t *testing.T, p *Peer) {
	p.Exec(t, "Passw0rd-user\n", "kinit", "-f", "user")

	testCases := []struct {
		name     string
		have     string
		tls      bool
		args     []string
		settings []func(*service.Settings)
		expected string
	}{
		{name: "Get", expected: "user@INTEROP.TEST||\n200"},
		{name: "Post", have: LongText, expected: "user@INTEROP.TEST||" + LongText + "\n200"},
		{name: "AcceptorSubkey", settings: []func(*service.Settings){service.AssertAcceptorSubkey(true)}, expected: "user@INTEROP.TEST||\n200"},
		{name: "Delegation", args: []string{"deleg"}, expected: "user@INTEROP.TEST|delegated|\n200"},
		{name: "TLS", tls: true, have: LongText, expected: "user@INTEROP.TEST||" + LongText + "\n200"},
	}

	for _, tc := range testCases {
		if len(tc.args) > 0 && !p.WebDelegation {
			continue
		}

		if p.WebDelegates {
			tc.expected = strings.Replace(tc.expected, "||", "|delegated|", 1)
		}

		t.Run(tc.name, func(t *testing.T) {
			url := p.serve(t, tc.tls, tc.settings...)

			var stdout, stderr bytes.Buffer

			cmd := exec.CommandContext(t.Context(), "docker", append([]string{"exec", "-i", p.ID, "httppeer", url}, tc.args...)...)
			cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(tc.have), &stdout, &stderr

			require.NoError(t, cmd.Run(), stderr.String())
			assert.True(t, tc.expected == stdout.String(), "%.200s", stdout.String())
		})
	}
}

// RFC 4559 Section 4 and RFC 5929 Section 4.
func testWebServer(t *testing.T, p *Peer) {
	cl := p.Login(t, "user", "Passw0rd-user", "forwardable = true")

	testCases := []struct {
		name     string
		have     string
		scheme   string
		settings []func(*spnego.Client)
		expected string
	}{
		{name: "Get", scheme: "http", expected: "user@INTEROP.TEST||"},
		{name: "Mutual", scheme: "http", settings: []func(*spnego.Client){spnego.TokenOptions(Mutual)}, expected: "user@INTEROP.TEST||"},
		{name: "Post", scheme: "http", have: LongText, settings: []func(*spnego.Client){spnego.TokenOptions(Mutual)}, expected: "user@INTEROP.TEST||" + LongText},
		{name: "InitiatorSubkey", scheme: "http", settings: []func(*spnego.Client){spnego.TokenOptions(Mutual, spnego.InitiatorSubkey())}, expected: "user@INTEROP.TEST||"},
		{name: "Delegation", scheme: "http", settings: []func(*spnego.Client){spnego.TokenOptions(Mutual, spnego.Delegation())}, expected: "user@INTEROP.TEST|delegated|"},
		{name: "TLS", scheme: "https", have: LongText, settings: []func(*spnego.Client){spnego.ChannelBindingTLSServerEndPoint(), spnego.TokenOptions(Mutual)}, expected: "user@INTEROP.TEST||" + LongText},
		{name: "AnotherChannelBinding", scheme: "https", settings: []func(*spnego.Client){spnego.TokenOptions(Mutual, spnego.ChannelBinding(&gssapi.ChannelBinding{ApplicationData: []byte("tls-server-end-point:another")}))}, expected: "user@INTEROP.TEST||"},
	}

	for _, tc := range testCases {
		if tc.name == "Delegation" && !p.WebDelegation {
			continue
		}

		t.Run(tc.name, func(t *testing.T) {
			resp, err := spnego.NewClient(cl, p.web(), "", tc.settings...).Post(tc.scheme+"://web.interop.test/", "text/plain", strings.NewReader(tc.have))
			require.NoError(t, err)

			defer resp.Body.Close()

			actual, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			assert.Equal(t, http.StatusOK, resp.StatusCode)
			assert.True(t, tc.expected == string(actual), "%.200s", actual)
		})
	}

	t.Run("WithoutCredentials", func(t *testing.T) {
		resp, err := p.web().Get("http://web.interop.test/")
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
		assert.Contains(t, resp.Header.Values(spnego.HTTPHeaderAuthResponse), spnego.HTTPHeaderAuthResponseValueKey)
	})

	t.Run("SeveralRequests", func(t *testing.T) {
		c := spnego.NewClient(cl, p.web(), "", spnego.TokenOptions(Mutual))

		for range 3 {
			resp, err := c.Get("http://web.interop.test/")
			require.NoError(t, err)

			actual, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())
			assert.Equal(t, "user@INTEROP.TEST||", string(actual))
		}
	})
}

func (p *Peer) web() *http.Client {
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}

			return new(net.Dialer).DialContext(ctx, network, net.JoinHostPort(p.IP, port))
		},
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}}
}

func (p *Peer) serve(t *testing.T, secure bool, settings ...func(*service.Settings)) string {
	t.Helper()

	listener, address := p.Listen(t)

	server := httptest.NewUnstartedServer(nil)
	require.NoError(t, server.Listener.Close())
	server.Listener = listener

	settings = append(settings, service.AcceptPACWithoutLogonInfo(!p.PAC))
	scheme := "http"

	if secure {
		scheme = "https"

		server.StartTLS()

		binding, err := gssapi.NewChannelBindingTLSServerEndPoint(server.Certificate())
		require.NoError(t, err)

		settings = append(settings, service.RequireChannelBinding(binding))
	} else {
		server.Start()
	}

	t.Cleanup(server.Close)

	server.Config.Handler = spnego.SPNEGOKRB5Authenticate(http.HandlerFunc(echo), p.Keytab(t, "service"), settings...)

	return scheme + "://" + address + "/"
}

func echo(w http.ResponseWriter, r *http.Request) {
	creds := identity.FromHTTPRequestContext(r).(*credentials.Credentials)
	delegated := ""

	if _, ok := creds.DelegatedCredentials(); ok {
		delegated = "delegated"
	}

	body, _ := io.ReadAll(r.Body)

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")

	_, _ = fmt.Fprintf(w, "%s@%s|%s|", creds.UserName(), creds.Realm(), delegated)
	_, _ = w.Write(body)
}
