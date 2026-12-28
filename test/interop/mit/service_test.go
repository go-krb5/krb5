// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package mit

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/service"
	"github.com/go-krb5/krb5/spnego"

	"github.com/go-krb5/krb5/test/interop/internal/suite"
)

// RFC 4120 Section 3.2.3.
func TestServiceRefusesAReplay(t *testing.T) {
	p := suite.Start(t, implementation)
	cl := p.Login(t, "user", "Passw0rd-user")

	server := httptest.NewServer(spnego.SPNEGOKRB5Authenticate(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), p.Keytab(t, "service"), service.AcceptPACWithoutLogonInfo(true)))
	defer server.Close()

	for _, name := range []string{"First", "Second"} {
		t.Run(name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
			require.NoError(t, err)
			require.NoError(t, spnego.SetSPNEGOHeader(cl, req, suite.ServicePrincipal))

			var (
				wg                sync.WaitGroup
				accepted, refused atomic.Int32
			)

			for range 10 {
				wg.Go(func() {
					resp, err := http.DefaultClient.Do(req.Clone(t.Context()))
					if !assert.NoError(t, err) {
						return
					}

					defer resp.Body.Close()

					switch resp.StatusCode {
					case http.StatusOK:
						accepted.Add(1)
					case http.StatusUnauthorized:
						refused.Add(1)
					}
				})
			}

			wg.Wait()

			assert.Equal(t, int32(1), accepted.Load())
			assert.Equal(t, int32(9), refused.Load())
		})
	}
}
