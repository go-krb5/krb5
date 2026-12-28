// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package krb5test

import (
	"cmp"
	"encoding/hex"
	"maps"
	"net"
	"os"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/client"
	"github.com/go-krb5/krb5/config"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/keytab"
	"github.com/go-krb5/krb5/test/testdata"
)

func TestClientGetServiceTicketOlderKDC(t *testing.T) {
	if testing.Short() {
		t.Skip("needs the KDCs of go-krb5/krb5-test, which are not used with -short")
	}

	b, err := hex.DecodeString(testdata.KEYTAB_TESTUSER1_TEST_GOKRB5)
	require.NoError(t, err)

	kt := keytab.New()
	require.NoError(t, kt.Unmarshal(b))

	c, err := config.NewFromString(testdata.KRB5_CONF)
	require.NoError(t, err)

	c.Realms[0].KDC = []string{net.JoinHostPort(cmp.Or(os.Getenv("TEST_KDC_ADDR"), testdata.KDC_IP_TEST_GOKRB5), testdata.KDC_PORT_TEST_GOKRB5_OLD)}
	cl := client.NewWithKeytab("testuser1", "TEST.GOKRB5", kt, c)

	require.NoError(t, cl.Login())

	spn := "HTTP/host.test.gokrb5"

	tkt, key, err := cl.GetServiceTicket(spn)
	require.NoError(t, err)

	assert.Equal(t, spn, tkt.SName.PrincipalNameString())
	assert.Equal(t, etypeID.AES256_CTS_HMAC_SHA1_96, key.KeyType)
}

// RFC 4120 Section 7.2.3.2.
func TestClientFindsTheKDCInDNS(t *testing.T) {
	if testing.Short() {
		t.Skip("needs the DNS server of go-krb5/krb5-test, which is not used with -short")
	}

	b, err := hex.DecodeString(testdata.KEYTAB_TESTUSER1_TEST_GOKRB5)
	require.NoError(t, err)

	kt := keytab.New()
	require.NoError(t, kt.Unmarshal(b))

	c, err := config.NewFromString(testdata.KRB5_CONF)
	require.NoError(t, err)

	c.LibDefaults.DNSLookupKDC = true
	c.Realms = nil

	count, actual, err := c.GetKDCs(c.LibDefaults.DefaultRealm, true)
	require.NoError(t, err)
	assert.Equal(t, 5, count)

	assert.ElementsMatch(t, []string{"kdc.test.krb5:88", "kdc1a.test.krb5:88", "kdc2a.test.krb5:88", "kdc1b.test.krb5:88", "kdc2b.test.krb5:88"}, slices.Collect(maps.Values(actual)))

	assert.NoError(t, client.NewWithKeytab("testuser1", "TEST.GOKRB5", kt, c).Login())
}
