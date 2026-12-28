// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package spnego

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/gssapi"
	"github.com/go-krb5/krb5/service"
)

func TestSPNEGOKRB5AuthenticateUnauthorizedHandlerAnswersARequestWithoutCredentials(t *testing.T) {
	t.Parallel()

	var handled, served bool

	inner := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { served = true })

	r := httptest.NewRequest(http.MethodGet, "http://host.test.gokrb5/", nil)
	w := httptest.NewRecorder()

	SPNEGOKRB5Authenticate(inner, testKeytab(t), service.UnauthorizedHandler(unauthorizedHandler(&handled))).ServeHTTP(w, r)

	assert.True(t, handled)
	assert.False(t, served)
	assert.Equal(t, http.StatusUnauthorized, w.Code)
	assert.Equal(t, "please log in", w.Body.String())
	assert.Equal(t, HTTPHeaderAuthResponseValueKey, w.Header().Get(HTTPHeaderAuthResponse))
}

func TestSPNEGOKRB5AuthenticateUnauthorizedHandlerAnswersAMalformedToken(t *testing.T) {
	t.Parallel()

	var handled bool

	r := httptest.NewRequest(http.MethodGet, "http://host.test.gokrb5/", nil)
	r.Header.Set(HTTPHeaderAuthRequest, "Negotiate !not-base64!")

	w := httptest.NewRecorder()

	SPNEGOKRB5Authenticate(servedHandler(), testKeytab(t), service.UnauthorizedHandler(unauthorizedHandler(&handled))).ServeHTTP(w, r)

	assert.True(t, handled)
	assert.Equal(t, "please log in", w.Body.String())
	assert.Equal(t, spnegoNegTokenRespIncompleteKRB5, w.Header().Get(HTTPHeaderAuthResponse))
}

func TestSPNEGOKRB5AuthenticateUnauthorizedHandlerAnswersATokenThatIsNotSPNEGO(t *testing.T) {
	t.Parallel()

	var handled bool

	r := httptest.NewRequest(http.MethodGet, "http://host.test.gokrb5/", nil)
	r.Header.Set(HTTPHeaderAuthRequest, "Negotiate "+base64.StdEncoding.EncodeToString([]byte("not a token")))

	w := httptest.NewRecorder()

	SPNEGOKRB5Authenticate(servedHandler(), testKeytab(t), service.UnauthorizedHandler(unauthorizedHandler(&handled))).ServeHTTP(w, r)

	assert.True(t, handled)
	assert.Equal(t, "please log in", w.Body.String())
	assert.Equal(t, spnegoNegTokenRespIncompleteKRB5, w.Header().Get(HTTPHeaderAuthResponse))
}

func TestSPNEGOKRB5AuthenticateUnauthorizedHandlerAnswersARejectedToken(t *testing.T) {
	t.Parallel()

	var handled bool

	init, kt, _ := negTokenInitWithMIC(t)
	init.MechListMIC[len(init.MechListMIC)-1] ^= 0xff

	resp := negotiateOverHTTP(t, kt, init, service.UnauthorizedHandler(unauthorizedHandler(&handled)))

	assert.True(t, handled)
	assert.Equal(t, "please log in", resp.Body.String())
	assert.Equal(t, spnegoNegTokenRespReject, resp.Header().Get(HTTPHeaderAuthResponse))
}

func TestSPNEGOKRB5AuthenticateUnauthorizedHandlerAnswersAContinueNeededToken(t *testing.T) {
	t.Parallel()

	var handled bool

	init := NegTokenInit{
		MechTypes:      []asn1.ObjectIdentifier{oidNTLMSSP, gssapi.OIDKRB5.OID()},
		MechTokenBytes: []byte("NTLMSSP\x00\x01\x00\x00\x00"),
	}

	resp := negotiateOverHTTP(t, testKeytab(t), init, service.UnauthorizedHandler(unauthorizedHandler(&handled)))

	assert.True(t, handled)
	assert.Equal(t, "please log in", resp.Body.String())
	assert.Equal(t, http.StatusUnauthorized, resp.Code)

	nt := negTokenRespFromHeader(t, resp.Header().Get(HTTPHeaderAuthResponse))

	assert.EqualValues(t, NegStateAcceptIncomplete, nt.NegState)
}

func TestSPNEGOKRB5AuthenticateUnauthorizedHandlerDoesNotRunForAnAuthenticatedRequest(t *testing.T) {
	t.Parallel()

	var handled bool

	init, kt, _ := negTokenInitWithMIC(t)

	resp := negotiateOverHTTP(t, kt, init, service.UnauthorizedHandler(unauthorizedHandler(&handled)))

	assert.False(t, handled)
	assert.Equal(t, http.StatusOK, resp.Code)
	assert.Equal(t, "served", resp.Body.String())
}

func TestSPNEGOKRB5AuthenticateWithoutAnUnauthorizedHandlerSendsTheDefaultResponse(t *testing.T) {
	t.Parallel()

	r := httptest.NewRequest(http.MethodGet, "http://host.test.gokrb5/", nil)
	w := httptest.NewRecorder()

	SPNEGOKRB5Authenticate(servedHandler(), testKeytab(t)).ServeHTTP(w, r)

	assert.Equal(t, http.StatusUnauthorized, w.Code)
	assert.Equal(t, UnauthorizedMsg+"\n", w.Body.String())
	assert.Equal(t, HTTPHeaderAuthResponseValueKey, w.Header().Get(HTTPHeaderAuthResponse))
}

func unauthorizedHandler(called *bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		*called = true

		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("please log in"))
	})
}
