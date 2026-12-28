// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"bytes"
	"log"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/config"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/keytab"
)

func TestDiagnosticsReportsTheEncryptionTypesTheKeytabLacks(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		have     string
		expected string
	}{
		{name: "None", have: "aes256-cts-hmac-sha1-96"},
		{
			name:     "One",
			have:     "aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96",
			expected: "default_tkt_enctypes specifies 17 but this enctype is not available in the client's keytab",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			c, err := config.NewFromString("[libdefaults]\n default_realm = TEST.GOKRB5\n preferred_preauth_types = 18\n default_tkt_enctypes = " + tc.have + "\n[realms]\n TEST.GOKRB5 = {\n  kdc = 127.0.0.1:88\n }\n")
			require.NoError(t, err)

			kt := keytab.New()
			require.NoError(t, kt.AddEntry("testuser", "TEST.GOKRB5", "password", time.Unix(1700000000, 0), 1, etypeID.AES256_CTS_HMAC_SHA1_96))

			var b bytes.Buffer

			err = NewWithKeytab("testuser", "TEST.GOKRB5", kt, c).Diagnostics(&b)

			if tc.expected != "" {
				assert.EqualError(t, err, tc.expected)
			} else {
				assert.NoError(t, err)
			}

			assert.Contains(t, b.String(), "TCP KDCs: {\n  \"1\": \"127.0.0.1:88\"\n}")
		})
	}
}

func TestLogWritesToTheLoggerOfTheClient(t *testing.T) {
	t.Parallel()

	var b bytes.Buffer

	NewWithPassword("testuser", "TEST.GOKRB5", "password", config.New(), Logger(log.New(&b, "", 0))).Log("a %s", "message")

	assert.Equal(t, "a message\n", b.String())
}
