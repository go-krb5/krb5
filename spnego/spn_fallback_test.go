// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package spnego

import (
	"errors"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/client"
	"github.com/go-krb5/krb5/config"
	"github.com/go-krb5/krb5/iana/errorcode"
	"github.com/go-krb5/krb5/krberror"
	"github.com/go-krb5/krb5/messages"
)

func TestRequestSPNFallbackCanonicalizesOnlyAnUnknownPrincipal(t *testing.T) {
	testCases := []struct {
		name          string
		have          error
		expected      string
		expectedHost  string
		expectedAsked []string
	}{
		{name: "KnownPrincipal", have: nil, expected: fallbackAliasSPN, expectedHost: "alias.test.gokrb5"},
		{
			name:          "UnknownPrincipal",
			have:          krberror.Errorf(messages.KRBError{ErrorCode: errorcode.KDC_ERR_S_PRINCIPAL_UNKNOWN}, krberror.KDCError, "TGS Exchange Error"),
			expected:      "HTTP/canonical.test.gokrb5",
			expectedHost:  "canonical.test.gokrb5",
			expectedAsked: []string{"alias.test.gokrb5"},
		},
		{
			name:         "AnotherKDCError",
			have:         krberror.Errorf(messages.KRBError{ErrorCode: errorcode.KDC_ERR_PREAUTH_FAILED}, krberror.KDCError, "TGS Exchange Error"),
			expected:     fallbackAliasSPN,
			expectedHost: "alias.test.gokrb5",
		},
		{name: "NetworkError", have: errors.New("network unreachable"), expected: fallbackAliasSPN, expectedHost: "alias.test.gokrb5"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			asked := stubCNAME(t, "canonical.test.gokrb5.")
			probed := stubProbe(t, tc.have)

			spn, r := fallbackRequestSPN(t)

			assert.Equal(t, tc.expected, spn)
			assert.Equal(t, tc.expectedHost, r.Host)
			assert.Equal(t, []string{fallbackAliasSPN}, *probed)
			assert.Equal(t, tc.expectedAsked, *asked)
		})
	}
}

func TestRequestSPNFallbackDoesNotAskTheKDCOnBehalfOfAnotherUser(t *testing.T) {
	stubCNAME(t, "canonical.test.gokrb5.")
	probed := stubProbe(t, nil)

	cl := client.NewWithPassword("testuser", "TEST.GOKRB5", "password", fallbackConfig(t))

	r, err := http.NewRequest(http.MethodGet, "http://alias.test.gokrb5/", nil)
	require.NoError(t, err)

	imp, _ := impersonation(t)

	spn, err := requestSPN(cl, r, "", OnBehalfOf(imp))
	require.NoError(t, err)

	assert.Equal(t, fallbackAliasSPN, spn)
	assert.Empty(t, *probed)
}

func fallbackConfig(t *testing.T) *config.Config {
	t.Helper()

	cfg, err := config.NewFromString("[libdefaults]\n default_realm = TEST.GOKRB5\n dns_canonicalize_hostname = fallback\n")
	require.NoError(t, err)

	return cfg
}

func fallbackRequestSPN(t *testing.T) (string, *http.Request) {
	t.Helper()

	cl := client.NewWithPassword("testuser", "TEST.GOKRB5", "password", fallbackConfig(t))

	r, err := http.NewRequest(http.MethodGet, "http://alias.test.gokrb5/", nil)
	require.NoError(t, err)

	spn, err := requestSPN(cl, r, "")
	require.NoError(t, err)

	return spn, r
}

func stubProbe(t *testing.T, result error) *[]string {
	t.Helper()

	var probed []string

	original := probeServiceTicket
	probeServiceTicket = func(_ *client.Client, spn string) error {
		probed = append(probed, spn)

		return result
	}

	t.Cleanup(func() { probeServiceTicket = original })

	return &probed
}
