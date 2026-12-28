// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package spnego

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSPNEGOHTTPClientShouldStopAtARedirectAwayFromTheConfiguredSPNsHost(t *testing.T) {
	var reached atomic.Bool

	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer elsewhere.Close()

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://elsewhere.test/", http.StatusFound)
	}))
	defer origin.Close()

	httpCl := hostRoutingClient(map[string]string{
		hostOrigin:    origin.Listener.Addr().String(),
		hostElsewhere: elsewhere.Listener.Addr().String(),
	})

	spnegoCl := NewClient(nil, httpCl, "HTTP/origin.test")

	resp, err := spnegoCl.Get("http://origin.test/")
	if resp != nil {
		resp.Body.Close()
	}

	require.Error(t, err)
	assert.Contains(t, err.Error(), "elsewhere.test")
	assert.False(t, reached.Load(), "the redirect target must not be sent a ticket minted for another host")
}

func TestSPNEGOHTTPClientShouldFollowARedirectWithinTheConfiguredSPNsHost(t *testing.T) {
	var moved atomic.Bool

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/moved" {
			moved.Store(true)
			w.WriteHeader(http.StatusOK)

			return
		}

		http.Redirect(w, r, "/moved", http.StatusFound)
	}))
	defer origin.Close()

	httpCl := hostRoutingClient(map[string]string{hostOrigin: origin.Listener.Addr().String()})

	spnegoCl := NewClient(nil, httpCl, "HTTP/origin.test")

	resp, err := spnegoCl.Get("http://origin.test/")
	require.NoError(t, err)

	defer resp.Body.Close()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.True(t, moved.Load(), "a redirect that stays with the configured service must still be followed")
}

func TestSPNEGOHTTPClientShouldFollowARedirectToAnotherServer(t *testing.T) {
	testCases := []struct {
		name   string
		spn    string
		origin string
		target string
	}{
		{name: "OnAnotherPortOfTheConfiguredSPNsHost", spn: "HTTP/origin.test", origin: "origin.test:8080", target: "origin.test:9090"},
		{name: "OnAnotherHostWhenNoSPNIsConfigured", spn: "", origin: hostOrigin, target: hostElsewhere},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var reached atomic.Bool

			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				reached.Store(true)
				w.WriteHeader(http.StatusOK)
			}))
			defer target.Close()

			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "http://"+tc.target+"/", http.StatusFound)
			}))
			defer origin.Close()

			httpCl := hostRoutingClient(map[string]string{
				tc.origin: origin.Listener.Addr().String(),
				tc.target: target.Listener.Addr().String(),
			})

			resp, err := NewClient(nil, httpCl, tc.spn).Get("http://" + tc.origin + "/")
			require.NoError(t, err)

			defer resp.Body.Close()

			assert.True(t, reached.Load())
		})
	}
}

func hostRoutingClient(hosts map[string]string) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				target, ok := hosts[addr]
				if !ok {
					host, _, err := net.SplitHostPort(addr)
					if err != nil {
						return nil, err
					}

					if target, ok = hosts[host]; !ok {
						return nil, fmt.Errorf("no test server for host %q", host)
					}
				}

				var d net.Dialer

				return d.DialContext(ctx, network, target)
			},
		},
	}
}
