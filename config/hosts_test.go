// SPDX-FileCopyrightText: 2020 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/internal/fixture"
)

func TestConfigGetKDCsUsesConfiguredKDC(t *testing.T) {
	t.Parallel()

	krb5ConfWithKDCAndDNSLookupKDC := `
[libdefaults]
 dns_lookup_kdc = true

[realms]
 TEST.GOKRB5 = {
  kdc = kdc2b.test.krb5:88
 }
`

	c, err := NewFromString(krb5ConfWithKDCAndDNSLookupKDC)
	require.NoError(t, err)

	count, kdcs, err := c.GetKDCs("TEST.GOKRB5", false)
	require.NoError(t, err)
	require.Equal(t, 1, count)
	require.Equal(t, "kdc2b.test.krb5:88", kdcs[1])
}

func TestResolveKDCNoDNS(t *testing.T) {
	c, err := NewFromString(fixture.Read(t, "../test/fixtures/gokrb5/krb5.conf"))
	require.NoError(t, err)

	c.LibDefaults.DNSLookupKDC = false

	_, res, err := c.GetKDCs(c.LibDefaults.DefaultRealm, true)
	assert.NoError(t, err)

	expected := []string{
		"127.0.0.1:88",
		"127.0.0.2:88",
	}

	for _, s := range expected {
		var found bool

		for _, v := range res {
			if s == v {
				found = true
				break
			}
		}

		assert.True(t, found, "Record %s not found in results", s)
	}
}

func TestConfigGetKDCsShouldNotReorderTheConfiguredKDCs(t *testing.T) {
	t.Parallel()

	c, err := NewFromString(multiKDCConf)
	require.NoError(t, err)

	before := append([]string(nil), c.Realms[0].KDC...)

	for range 5 {
		_, _, err = c.GetKDCs("TEST.GOKRB5", true)
		require.NoError(t, err)
	}

	assert.Equal(t, before, c.Realms[0].KDC, "the returned order is randomized per call, the configuration is not")
}

func TestConfigGetKpasswdServersShouldNotReorderTheConfiguredServers(t *testing.T) {
	t.Parallel()

	c, err := NewFromString(multiKDCConf)
	require.NoError(t, err)

	before := append([]string(nil), c.Realms[0].KPasswdServer...)

	for range 5 {
		_, _, err = c.GetKpasswdServers("TEST.GOKRB5", true)
		require.NoError(t, err)
	}

	assert.Equal(t, before, c.Realms[0].KPasswdServer)
}

func TestConfigGetKDCsShouldBeSafeForConcurrentUse(t *testing.T) {
	t.Parallel()

	c, err := NewFromString(multiKDCConf)
	require.NoError(t, err)

	var wg sync.WaitGroup

	for range 8 {
		wg.Go(func() {
			for range 20 {
				if _, _, err := c.GetKDCs("TEST.GOKRB5", true); err != nil {
					panic(err)
				}
			}
		})
	}

	wg.Wait()

	assert.Len(t, c.Realms[0].KDC, 4)
}
