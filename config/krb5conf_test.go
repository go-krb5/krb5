// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/iana/etypeID"
)

// RFC 9588 Section 10.5.
func TestDisableEncryptedTimestamp(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		have     string
		expected bool
		err      string
	}{
		{name: "Default"},
		{name: "True", have: "disable_encrypted_timestamp = true", expected: true},
		{name: "False", have: "disable_encrypted_timestamp = no"},
		{name: "Invalid", have: "disable_encrypted_timestamp = maybe", err: "disable_encrypted_timestamp (maybe)"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			c, err := NewFromString("[realms]\n TEST.GOKRB5 = {\n  " + tc.have + "\n  kdc = kdc1.test.gokrb5\n }\n")
			if tc.err != "" {
				assert.ErrorContains(t, err, tc.err)

				return
			}

			require.NoError(t, err)
			require.Len(t, c.Realms, 1)
			assert.Equal(t, tc.expected, c.Realms[0].DisableEncryptedTimestamp)
		})
	}
}

func TestLoad(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name           string
		have           string
		expectedRealms int
		expectedErr    string
	}{
		{name: "Complete", have: krb5Conf, expectedRealms: 3},
		{name: "V4Lines", have: krb5ConfV4Lines, expectedRealms: 2, expectedErr: "v4 configurations are not supported"},
		{name: "RealmsAfterAppDefaults", have: krb5Conf2, expectedRealms: 2},
		{name: "NoBlankLines", have: krb5ConfNoBlankLines, expectedRealms: 2},
		{name: "Tabs", have: krb5ConfTabs, expectedRealms: 2},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			path := filepath.Join(t.TempDir(), "krb5.conf")
			require.NoError(t, os.WriteFile(path, []byte(tc.have), 0o600))

			c, err := Load(path)
			fromString, errFromString := NewFromString(tc.have)

			if tc.expectedErr == "" {
				require.NoError(t, err)
				require.NoError(t, errFromString)
			} else {
				require.EqualError(t, err, tc.expectedErr)
				require.ErrorAs(t, err, new(UnsupportedDirective))
				require.EqualError(t, errFromString, tc.expectedErr)
			}

			assert.Equal(t, c, fromString)

			assert.Equal(t, "TEST.GOKRB5", c.LibDefaults.DefaultRealm)
			assert.Equal(t, false, c.LibDefaults.DNSLookupRealm)
			assert.Equal(t, false, c.LibDefaults.DNSLookupKDC)
			assert.Equal(t, time.Duration(10)*time.Hour, c.LibDefaults.TicketLifetime)
			assert.Equal(t, true, c.LibDefaults.Forwardable)
			assert.Equal(t, "FILE:/etc/krb5.keytab", c.LibDefaults.DefaultKeytabName)
			assert.Equal(t, "FILE:/home/krb5/client.keytab", c.LibDefaults.DefaultClientKeytabName)
			assert.Equal(t, []string{"aes256-cts-hmac-sha1-96", "aes128-cts-hmac-sha1-96"}, c.LibDefaults.DefaultTktEnctypes)

			assert.Equal(t, tc.expectedRealms, len(c.Realms))
			assert.Equal(t, "TEST.GOKRB5", c.Realms[0].Realm)
			assert.Equal(t, []string{"10.80.88.88:749"}, c.Realms[0].AdminServer)
			assert.Equal(t, []string{"10.80.88.88:464"}, c.Realms[0].KPasswdServer)
			assert.Equal(t, "test.gokrb5", c.Realms[0].DefaultDomain)
			assert.Equal(t, []string{"10.80.88.88:88", "assume.port.num:88", "some.other.port:1234", "10.80.88.88:88"}, c.Realms[0].KDC)
			assert.Equal(t, []string{"kerberos.example.com:88", "kerberos-1.example.com:88"}, c.Realms[1].KDC)
			assert.Equal(t, []string{"kerberos.example.com"}, c.Realms[1].AdminServer)

			assert.Equal(t, "TEST.GOKRB5", c.DomainRealm[".test.gokrb5"])
			assert.Equal(t, "TEST.GOKRB5", c.DomainRealm["test.gokrb5"])
			assert.True(t, c.LibDefaults.NoAddresses)
		})
	}
}

func TestParseDuration(t *testing.T) {
	t.Parallel()

	hms, _ := time.ParseDuration("12h30m15s")
	hm, _ := time.ParseDuration("12h30m")
	h, _ := time.ParseDuration("12h")

	var tests = []struct {
		timeStr  string
		duration time.Duration
	}{
		{"100", time.Duration(100) * time.Second},
		{"12:30", hm},
		{"12:30:15", hms},
		{"1d12h30m15s", time.Duration(24)*time.Hour + hms},
		{"1d12h30m", time.Duration(24)*time.Hour + hm},
		{"1d12h", time.Duration(24)*time.Hour + h},
		{"1d", time.Duration(24) * time.Hour},
	}
	for _, test := range tests {
		d, err := parseDuration(test.timeStr)
		assert.NoError(t, err)

		assert.Equal(t, test.duration, d, "Duration not as expected for: "+test.timeStr)
	}
}

func TestResolveRealm(t *testing.T) {
	t.Parallel()

	c, err := NewFromString(krb5Conf)
	require.NoError(t, err)

	testCases := []struct {
		domainName string
		expected   string
	}{
		{"unknown.com", ""},
		{"hostname1.example.com", "EXAMPLE.COM"},
		{"hostname2.example.com", "TEST.GOKRB5"},
		{"one.two.three.example.com", "EXAMPLE.COM"},
		{".test.gokrb5", "TEST.GOKRB5"},
		{"foo.testlowercase.org", "lowercase.org"},
	}
	for _, tc := range testCases {
		t.Run(tc.domainName, func(t *testing.T) {
			have := c.ResolveRealm(tc.domainName)
			assert.Equal(t, tc.expected, have)
		})
	}
}

func TestJSON(t *testing.T) {
	t.Parallel()

	c, err := NewFromString(krb5Conf)
	require.NoError(t, err)

	c.LibDefaults.K5LoginDirectory = "/home/test"
	c.LibDefaults.DefaultCCacheName = "FILE:/tmp/krb5cc_test"

	j, err := c.JSON()
	require.NoError(t, err)

	assert.Equal(t, krb5ConfJson, j)

	t.Log(j)
}

func TestParseETypesShouldFollowCryptoRegistry(t *testing.T) {
	t.Run("ShouldExcludeUnregistered", func(t *testing.T) {
		crypto.DeleteEType(etypeID.AES128_CTS_HMAC_SHA1_96)

		t.Cleanup(func() {
			require.NoError(t, crypto.AddEType(etypeID.AES128_CTS_HMAC_SHA1_96, &crypto.Aes128CtsHmacSha96{}))
		})

		have := parseETypes([]string{"aes256-cts-hmac-sha1-96", "aes128-cts-hmac-sha1-96"}, false)
		assert.Equal(t, []int32{etypeID.AES256_CTS_HMAC_SHA1_96}, have)
	})

	t.Run("ShouldIncludeNewlyRegistered", func(t *testing.T) {
		require.NoError(t, crypto.AddEType(etypeID.CAMELLIA256_CTS_CMAC, &crypto.Aes256CtsHmacSha96{}))

		t.Cleanup(func() {
			crypto.DeleteEType(etypeID.CAMELLIA256_CTS_CMAC)
		})

		have := parseETypes([]string{"camellia256-cts-cmac"}, false)
		assert.Equal(t, []int32{etypeID.CAMELLIA256_CTS_CMAC}, have)
	})

	t.Run("ShouldExcludeWeakUnlessAllowed", func(t *testing.T) {
		require.NoError(t, crypto.AddEType(etypeID.DES_CBC_MD5, &crypto.Aes256CtsHmacSha96{}))

		t.Cleanup(func() {
			crypto.DeleteEType(etypeID.DES_CBC_MD5)
		})

		assert.Empty(t, parseETypes([]string{"des-cbc-md5"}, false))
		assert.Equal(t, []int32{etypeID.DES_CBC_MD5}, parseETypes([]string{"des-cbc-md5"}, true))
		assert.Empty(t, parseETypes([]string{"DES-CBC-MD5"}, false))
		assert.Equal(t, []int32{etypeID.DES_CBC_MD5}, parseETypes([]string{"DES-CBC-MD5"}, true))
	})
}

func TestParseETypes(t *testing.T) {
	testCases := []struct {
		name      string
		have      []string
		allowWeak bool
		expected  []int32
	}{
		{
			name:     "ShouldExcludeDeprecatedByDefault",
			have:     []string{"aes256-cts-hmac-sha1-96", "des3-cbc-sha1-kd", "arcfour-hmac-md5"},
			expected: []int32{etypeID.AES256_CTS_HMAC_SHA1_96},
		},
		{
			name:     "ShouldMatchNameCaseInsensitively",
			have:     []string{"AES256-CTS-HMAC-SHA1-96", "Aes128-Cts"},
			expected: []int32{etypeID.AES256_CTS_HMAC_SHA1_96, etypeID.AES128_CTS_HMAC_SHA1_96},
		},
		{name: "ShouldExcludeUnknownName", have: []string{"not-an-enctype"}, allowWeak: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, parseETypes(tc.have, tc.allowWeak))
		})
	}
}

func TestDefaultEnctypesIncludeRFC8009(t *testing.T) {
	t.Parallel()

	c := New()

	testCases := []struct {
		name string
		ids  []int32
	}{
		{"default_tkt_enctypes", c.LibDefaults.DefaultTktEnctypeIDs},
		{"default_tgs_enctypes", c.LibDefaults.DefaultTGSEnctypeIDs},
		{"permitted_enctypes", c.LibDefaults.PermittedEnctypeIDs},
	}

	for _, l := range testCases {
		assert.Contains(t, l.ids, etypeID.AES256_CTS_HMAC_SHA384_192, l.name)
		assert.Contains(t, l.ids, etypeID.AES128_CTS_HMAC_SHA256_128, l.name)
		assert.Contains(t, l.ids, etypeID.AES256_CTS_HMAC_SHA1_96, l.name)
		assert.Contains(t, l.ids, etypeID.AES128_CTS_HMAC_SHA1_96, l.name)
	}
}

func TestParseValuesContainingAnEqualsSign(t *testing.T) {
	t.Parallel()

	c, err := NewFromString("[libdefaults]\n default_realm = TEST.GOKRB5\n default_keytab_name = FILE:/etc/krb5.keytab?a=b\n")
	require.NoError(t, err)

	assert.Equal(t, "FILE:/etc/krb5.keytab?a=b", c.LibDefaults.DefaultKeytabName)
}

func TestNewFromStringShouldReportALineTooLongForTheScanner(t *testing.T) {
	t.Parallel()

	s := "[libdefaults]\n  default_realm = " + strings.Repeat("A", bufio.MaxScanTokenSize+1) + "\n  forwardable = true\n"

	c, err := NewFromString(s)

	require.Error(t, err, "a configuration read only in part must not be returned as if it were whole")
	assert.ErrorIs(t, err, bufio.ErrTooLong)
	assert.Nil(t, c)
}

func TestParsePreferredPreauthTypes(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		value    string
		expected []int
	}{
		{"MITDocumentedDefault", "17, 16, 15, 14", []int{17, 16, 15, 14}},
		{"CommasOnly", "17,16,15,14", []int{17, 16, 15, 14}},
		{"WhitespaceOnly", "17 16\t15", []int{17, 16, 15}},
		{"MixedSeparators", "17 ,16,  15 , 14", []int{17, 16, 15, 14}},
		{"Single", "2", []int{2}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			c, err := NewFromString("[libdefaults]\n default_realm = TEST.GOKRB5\n preferred_preauth_types = " + tc.value + "\n")
			require.NoError(t, err)

			assert.Equal(t, tc.expected, c.LibDefaults.PreferredPreauthTypes)
		})
	}
}

func TestParsePreferredPreauthTypesRejectsAnInvalidList(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name string
		have string
	}{
		{name: "NonNumericEntry", have: "17, pkinit"},
		{name: "OnlyAComma", have: ","},
		{name: "OnlyACommaAndSpaces", have: " , "},
		{name: "EmptyQuotes", have: `""`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := NewFromString("[libdefaults]\n default_realm = TEST.GOKRB5\n preferred_preauth_types = " + tc.have + "\n")
			assert.Error(t, err)
		})
	}
}

func TestParseRealmsIgnoresNestedSubsections(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name                string
		have                string
		expectedAdminServer []string
	}{
		{
			name: "InARealm",
			have: `[realms]
 TEST.GOKRB5 = {
  kdc = kdc1.test.gokrb5
  unknown = {
   kdc = kdc.evil.example
   setting = 1
  }
  admin_server = kadmin.test.gokrb5
 }
`,
			expectedAdminServer: []string{"kadmin.test.gokrb5"},
		},
		{
			name: "InAnotherSubsection",
			have: `[realms]
 TEST.GOKRB5 = {
  outer = {
   inner = {
    kdc = kdc.evil.example
   }
   kdc = kdc.evil.example
  }
  kdc = kdc1.test.gokrb5
 }
`,
		},
		{
			name: "ClosingOnePerLine",
			have: `[realms]
 TEST.GOKRB5 = {
  kdc = kdc1.test.gokrb5
  unknown = {
   setting = 1
  }}
 OTHER.GOKRB5 = {
  empty = { }
  kdc = kdc.other.gokrb5
 }
`,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var (
				c   *Config
				err error
			)

			require.NotPanics(t, func() { c, err = NewFromString(tc.have) })
			require.NoError(t, err)
			require.Len(t, c.Realms, 1)

			assert.Equal(t, "TEST.GOKRB5", c.Realms[0].Realm)
			assert.Equal(t, []string{nestedRealmKDC}, c.Realms[0].KDC)
			assert.Equal(t, tc.expectedAdminServer, c.Realms[0].AdminServer)
		})
	}
}

func TestParseRealmsRefusesAnUnmatchedClosingBrace(t *testing.T) {
	t.Parallel()

	_, err := NewFromString("[realms]\n TEST.GOKRB5 = {\n  kdc = kdc1.test.gokrb5\n }\n }\n")
	assert.Error(t, err)
}

func TestParseRealmsReadsARealmOnOneLineAsARelation(t *testing.T) {
	t.Parallel()

	var (
		c   *Config
		err error
	)

	require.NotPanics(t, func() { c, err = NewFromString("[realms]\n TEST.GOKRB5 = { kdc = kdc1.test.gokrb5 }\n") })
	require.NoError(t, err)
	assert.Empty(t, c.Realms)
}
