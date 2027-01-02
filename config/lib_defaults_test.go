// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLibDefaultsReadsEveryRelation(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		have     string
		expected func(l *LibDefaults)
	}{
		{name: "AllowWeakCrypto", have: "allow_weak_crypto = true", expected: func(l *LibDefaults) { l.AllowWeakCrypto = true }},
		{name: "Canonicalize", have: "canonicalize = true", expected: func(l *LibDefaults) { l.Canonicalize = true }},
		{name: "CCacheType", have: "ccache_type = 3", expected: func(l *LibDefaults) { l.CCacheType = 3 }},
		{name: "Clockskew", have: "clockskew = 60", expected: func(l *LibDefaults) { l.Clockskew = time.Minute }},
		{name: "DefaultRealm", have: "default_realm = TEST.GOKRB5", expected: func(l *LibDefaults) { l.DefaultRealm = "TEST.GOKRB5" }},
		{name: "DNSCanonicalizeHostname", have: "dns_canonicalize_hostname = false", expected: func(l *LibDefaults) { l.DNSCanonicalizeHostname = false }},
		{name: "DNSCanonicalizeHostnameFallback", have: "dns_canonicalize_hostname = fallback", expected: func(l *LibDefaults) {
			l.DNSCanonicalizeHostname, l.DNSCanonicalizeHostnameFallback = false, true
		}},
		{name: "Forwardable", have: "forwardable = true", expected: func(l *LibDefaults) { l.Forwardable = true }},
		{name: "IgnoreAcceptorHostname", have: "ignore_acceptor_hostname = true", expected: func(l *LibDefaults) { l.IgnoreAcceptorHostname = true }},
		{name: "K5LoginAuthoritative", have: "k5login_authoritative = false", expected: func(l *LibDefaults) { l.K5LoginAuthoritative = false }},
		{name: "K5LoginDirectory", have: "k5login_directory = /var/k5login", expected: func(l *LibDefaults) { l.K5LoginDirectory = "/var/k5login" }},
		{name: "KCMSocket", have: "kcm_socket = /run/kcm", expected: func(l *LibDefaults) { l.KCMSocket = "/run/kcm" }},
		{name: "KDCDefaultOptions", have: "kdc_default_options = 0x40000000", expected: func(l *LibDefaults) { l.KDCDefaultOptions.Bytes = []byte{0x40, 0, 0, 0} }},
		{name: "KDCTimeSync", have: "kdc_timesync = 0", expected: func(l *LibDefaults) { l.KDCTimeSync = 0 }},
		{name: "NoAddresses", have: "noaddresses = false", expected: func(l *LibDefaults) { l.NoAddresses = false }},
		{name: "PreferredPreauthTypes", have: "preferred_preauth_types = 18, 17", expected: func(l *LibDefaults) { l.PreferredPreauthTypes = []int{18, 17} }},
		{name: "Proxiable", have: "proxiable = true", expected: func(l *LibDefaults) { l.Proxiable = true }},
		{name: "RDNS", have: "rdns = false", expected: func(l *LibDefaults) { l.RDNS = false }},
		{name: "RealmTryDomains", have: "realm_try_domains = 2", expected: func(l *LibDefaults) { l.RealmTryDomains = 2 }},
		{name: "RenewLifetime", have: "renew_lifetime = 7d", expected: func(l *LibDefaults) { l.RenewLifetime = 7 * 24 * time.Hour }},
		{name: "SafeChecksumType", have: "safe_checksum_type = 16", expected: func(l *LibDefaults) { l.SafeChecksumType = 16 }},
		{name: "SPAKEPreauthGroups", have: "spake_preauth_groups = P-256, edwards25519", expected: func(l *LibDefaults) { l.SPAKEPreauthGroups = []string{"P-256", "edwards25519"} }},
		{name: "SPAKEPreauthGroupsNone", have: `spake_preauth_groups = ""`, expected: func(l *LibDefaults) { l.SPAKEPreauthGroups = []string{} }},
		{name: "TicketLifetime", have: "ticket_lifetime = 10h", expected: func(l *LibDefaults) { l.TicketLifetime = 10 * time.Hour }},
		{name: "UDPPreferenceLimit", have: "udp_preference_limit = 1", expected: func(l *LibDefaults) { l.UDPPreferenceLimit = 1 }},
		{name: "UDPPreferenceLimitAboveTheMaximum", have: "udp_preference_limit = 100000", expected: func(l *LibDefaults) { l.UDPPreferenceLimit = maxUDPPreference }},
		{name: "VerifyAPReqNofail", have: "verify_ap_req_nofail = true", expected: func(l *LibDefaults) { l.VerifyAPReqNofail = true }},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			c, err := NewFromString("[libdefaults]\n " + tc.have + "\n")
			require.NoError(t, err)

			expected := newLibDefaults()
			tc.expected(&expected)

			assert.Equal(t, expected, c.LibDefaults)
		})
	}
}

func TestLibDefaultsRefusesAnInvalidValue(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name string
		have string
	}{
		{name: "Boolean", have: "forwardable = maybe"},
		{name: "BooleanOrFallback", have: "dns_canonicalize_hostname = maybe"},
		{name: "Integer", have: "kdc_timesync = one"},
		{name: "KDCOptions", have: "kdc_default_options = 0xnone"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := NewFromString("[libdefaults]\n " + tc.have + "\n")

			assert.Error(t, err)
		})
	}
}
