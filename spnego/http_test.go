// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package spnego

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"

	"github.com/gorilla/sessions"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/x/identity"

	"github.com/go-krb5/krb5/client"
	"github.com/go-krb5/krb5/config"
	"github.com/go-krb5/krb5/gssapi"
	"github.com/go-krb5/krb5/keytab"
	"github.com/go-krb5/krb5/service"
	"github.com/go-krb5/krb5/test/testdata"
)

func TestServiceSPNEGOKRBNoAuthHeader(t *testing.T) {
	s := httpServer(t)
	defer s.Close()

	r, _ := http.NewRequest(http.MethodGet, s.URL, nil)

	httpResp, err := http.DefaultClient.Do(r)
	require.NoError(t, err)

	assert.Equal(t, http.StatusUnauthorized, httpResp.StatusCode)
	assert.Equal(t, "Negotiate", httpResp.Header.Get("WWW-Authenticate"))
}

func TestSPNEGOHTTPClientRedirectLimit(t *testing.T) {
	testCases := []struct {
		name     string
		settings []func(*Client)
		expected int
	}{
		{
			name:     "ShouldDefaultToTenRedirects",
			expected: 10,
		},
		{
			name:     "ShouldUseConfiguredLimitAboveTheDefault",
			settings: []func(*Client){MaxRedirects(20)},
			expected: 20,
		},
		{
			name:     "ShouldUseConfiguredLimitBelowTheDefault",
			settings: []func(*Client){MaxRedirects(2)},
			expected: 2,
		},
		{
			name:     "ShouldDefaultWhenLimitIsZero",
			settings: []func(*Client){MaxRedirects(0)},
			expected: 10,
		},
		{
			name:     "ShouldDefaultWhenLimitIsNegative",
			settings: []func(*Client){MaxRedirects(-1)},
			expected: 10,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int64

			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				http.Redirect(w, r, "/redirected", http.StatusFound)
			}))
			defer s.Close()

			spnegoCl := NewClient(nil, nil, "", tc.settings...)

			resp, err := spnegoCl.Get(s.URL)
			if resp != nil {
				resp.Body.Close()
			}

			assert.EqualError(t, err, fmt.Sprintf("stopped after %d redirects", tc.expected))
			assert.Equal(t, int64(tc.expected), requests.Load())
		})
	}
}

func TestSPNEGOHTTPClientShouldFollowMoreRedirectsThanTheDefaultWhenConfigured(t *testing.T) {
	var requests atomic.Int64

	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) <= 15 {
			http.Redirect(w, r, "/redirected", http.StatusFound)

			return
		}

		w.WriteHeader(http.StatusOK)
	}))
	defer s.Close()

	spnegoCl := NewClient(nil, nil, "", MaxRedirects(20))

	resp, err := spnegoCl.Get(s.URL)
	require.NoError(t, err)

	defer resp.Body.Close()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, int64(16), requests.Load())
}

func TestClientShouldDeriveChannelBindingFromResponseTLS(t *testing.T) {
	t.Parallel()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	resp, err := srv.Client().Get(srv.URL)
	require.NoError(t, err)

	t.Cleanup(func() { _ = resp.Body.Close() })
	require.NotNil(t, resp.TLS)

	c := NewClient(nil, srv.Client(), "HTTP/localhost", ChannelBindingTLSServerEndPoint())

	opts := c.requestTokenOptions(resp)
	require.Len(t, opts, 1)

	expected, err := gssapi.NewChannelBindingTLSServerEndPoint(resp.TLS.PeerCertificates[0])
	require.NoError(t, err)

	assert.Equal(t, expected.ApplicationData, newKRB5TokenOptions(opts...).channelBinding.ApplicationData)
}

func TestClientShouldNotDeriveChannelBindingWithoutTLS(t *testing.T) {
	t.Parallel()

	c := NewClient(nil, nil, "HTTP/localhost", ChannelBindingTLSServerEndPoint())

	assert.Empty(t, c.requestTokenOptions(&http.Response{}))
}

func TestClientShouldNotDeriveChannelBindingWhenNotConfigured(t *testing.T) {
	t.Parallel()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	resp, err := srv.Client().Get(srv.URL)
	require.NoError(t, err)

	t.Cleanup(func() { _ = resp.Body.Close() })

	c := NewClient(nil, srv.Client(), "HTTP/localhost")

	assert.Empty(t, c.requestTokenOptions(resp))
}

func TestClientExplicitChannelBindingShouldWinOverAutoDerivation(t *testing.T) {
	t.Parallel()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	resp, err := srv.Client().Get(srv.URL)
	require.NoError(t, err)

	t.Cleanup(func() { _ = resp.Body.Close() })

	explicit := &gssapi.ChannelBinding{ApplicationData: []byte("tls-exporter:explicit")}

	c := NewClient(nil, srv.Client(), "HTTP/localhost",
		ChannelBindingTLSServerEndPoint(),
		TokenOptions(ChannelBinding(explicit)),
	)

	assert.Same(t, explicit, newKRB5TokenOptions(c.requestTokenOptions(resp)...).channelBinding)
}

func httpServer(t *testing.T) *httptest.Server {
	l := log.New(os.Stderr, "GOKRB5 Service Tests: ", log.LstdFlags)
	b, _ := hex.DecodeString(testdata.HTTP_KEYTAB)
	kt := keytab.New()
	require.NoError(t, kt.Unmarshal(b))

	th := http.HandlerFunc(testAppHandler)
	s := httptest.NewServer(SPNEGOKRB5Authenticate(th, kt, service.Logger(l), service.SessionManager(NewSessionMgr("krb5"))))

	return s
}

func testAppHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		maxUploadSize := int64(11240)
		if err := r.ParseMultipartForm(maxUploadSize); err != nil {
			http.Error(w, fmt.Sprintf("cannot parse multipart form: %v", err), http.StatusBadRequest)
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, maxUploadSize)

		file, _, err := r.FormFile("uploadfile")
		if err != nil {
			http.Error(w, "INVALID_FILE", http.StatusBadRequest)
			return
		}
		defer file.Close()

		_, err = io.Copy(io.Discard, file)
		if err != nil {
			http.Error(w, "WRITE_ERR", http.StatusInternalServerError)
			return
		}
	}

	w.WriteHeader(http.StatusOK)

	id := identity.FromHTTPRequestContext(r)
	fmt.Fprintf(w, "<html>\nTEST.GOKRB5 Handler\nAuthenticed user: %s\nUser's realm: %s\n</html>",
		id.UserName(),
		id.Domain())
}

func getClient(t *testing.T) *client.Client {
	b, _ := hex.DecodeString(testdata.KEYTAB_TESTUSER1_TEST_GOKRB5)
	kt := keytab.New()
	require.NoError(t, kt.Unmarshal(b))

	c, _ := config.NewFromString(testdata.KRB5_CONF)
	c.LibDefaults.NoAddresses = true

	addr := os.Getenv("TEST_KDC_ADDR")
	if addr == "" {
		addr = testdata.KDC_IP_TEST_GOKRB5
	}

	c.Realms[0].KDC = []string{addr + ":" + testdata.KDC_PORT_TEST_GOKRB5}
	c.Realms[0].KPasswdServer = []string{addr + ":464"}
	cl := client.NewWithKeytab("testuser1", "TEST.GOKRB5", kt, c)

	return cl
}

type SessionMgr struct {
	skey       []byte
	store      sessions.Store
	cookieName string
}

func NewSessionMgr(cookieName string) SessionMgr {
	skey := []byte("thisistestsecret")

	return SessionMgr{
		skey:       skey,
		store:      sessions.NewCookieStore(skey),
		cookieName: cookieName,
	}
}

func (smgr SessionMgr) Get(r *http.Request, k any) ([]byte, error) {
	s, err := smgr.store.Get(r, smgr.cookieName)
	if err != nil {
		return nil, err
	}

	if s == nil {
		return nil, errors.New("nil session")
	}

	b, ok := s.Values[k].([]byte)
	if !ok {
		return nil, fmt.Errorf("could not get bytes held in session at %s", k)
	}

	return b, nil
}

func (smgr SessionMgr) New(w http.ResponseWriter, r *http.Request, k any, v []byte) error {
	s, err := smgr.store.New(r, smgr.cookieName)
	if err != nil {
		return fmt.Errorf("could not get new session from session manager: %w", err)
	}

	s.Values[k] = v

	return s.Save(r, w)
}
