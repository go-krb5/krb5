// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package spnego

import (
	"net"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/client"
	"github.com/go-krb5/krb5/config"
)

func TestSetRequestSPNDoesNotConsultDNSWhenCanonicalizationIsDisabled(t *testing.T) {
	testCases := []struct {
		name string
		have string
	}{
		{name: "WithoutAPort", have: "host.test.gokrb5"},
		{name: "WithAPort", have: "host.test.gokrb5:8080"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			asked := stubCNAME(t, "elsewhere.attacker.example.")

			r, err := http.NewRequest(http.MethodGet, "http://"+tc.have+"/path", nil)
			require.NoError(t, err)

			pn, err := setRequestSPN(r, false)
			require.NoError(t, err)

			assert.Empty(t, *asked, "the resolver must not be consulted when canonicalization is disabled")
			assert.Equal(t, "HTTP/host.test.gokrb5", pn.PrincipalNameString())
			assert.Equal(t, tc.have, r.Host)
		})
	}
}

func TestSetRequestSPNCanonicalizesWhenEnabled(t *testing.T) {
	testCases := []struct {
		name         string
		have         string
		expected     string
		expectedHost string
	}{
		{name: "ShouldUseTheCanonicalName", have: "canonical.test.gokrb5.", expected: "HTTP/canonical.test.gokrb5", expectedHost: "canonical.test.gokrb5"},
		{name: "ShouldKeepTheHostWhenTheLookupFails", have: "", expected: "HTTP/host.test.gokrb5", expectedHost: "host.test.gokrb5"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			asked := stubCNAME(t, tc.have)

			r, err := http.NewRequest(http.MethodGet, "http://host.test.gokrb5/path", nil)
			require.NoError(t, err)

			pn, err := setRequestSPN(r, true)
			require.NoError(t, err)

			assert.Equal(t, []string{"host.test.gokrb5"}, *asked)
			assert.Equal(t, tc.expected, pn.PrincipalNameString())
			assert.Equal(t, tc.expectedHost, r.Host)
		})
	}
}

func TestCanonicalizeHostnameFollowsTheClientConfiguration(t *testing.T) {
	cfg := config.New()
	require.True(t, cfg.LibDefaults.DNSCanonicalizeHostname, "krb5.conf defaults the setting to true")

	cl := client.NewWithPassword("testuser", "TEST.GOKRB5", "password", cfg)
	assert.True(t, canonicalizeHostname(cl))

	cfg.LibDefaults.DNSCanonicalizeHostname = false

	assert.False(t, canonicalizeHostname(cl), "dns_canonicalize_hostname = false must be honoured")

	assert.True(t, canonicalizeHostname(nil))
}

func TestSetSPNEGOHeaderDoesNotCanonicalizeWhenDisabled(t *testing.T) {
	asked := stubCNAME(t, "elsewhere.attacker.example.")

	cfg, err := config.NewFromString("[libdefaults]\n default_realm = TEST.GOKRB5\n dns_canonicalize_hostname = false\n")
	require.NoError(t, err)
	require.False(t, cfg.LibDefaults.DNSCanonicalizeHostname)

	cl := client.NewWithPassword("testuser", "TEST.GOKRB5", "password", cfg)

	r, err := http.NewRequest(http.MethodGet, "http://host.test.gokrb5/path", nil)
	require.NoError(t, err)

	_ = SetSPNEGOHeader(cl, r, "")

	assert.Empty(t, *asked, "the resolver must not be consulted when the configuration disables it")
	assert.Equal(t, "host.test.gokrb5", r.Host)
}

func stubCNAME(t *testing.T, canonical string) *[]string {
	t.Helper()

	var asked []string

	original := lookupCNAME
	lookupCNAME = func(host string) (string, error) {
		asked = append(asked, host)

		if canonical == "" {
			return "", &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}

		return canonical, nil
	}

	t.Cleanup(func() { lookupCNAME = original })

	return &asked
}
