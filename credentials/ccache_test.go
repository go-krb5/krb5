// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package credentials

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/internal/fixture"
	"github.com/go-krb5/krb5/types"
)

func TestParse(t *testing.T) {
	t.Parallel()

	b, err := hex.DecodeString(fixture.Read(t, "../test/fixtures/gokrb5/ccache.hex"))
	require.NoError(t, err)

	c := new(CCache)

	require.NoError(t, c.Unmarshal(b))

	assert.Equal(t, uint8(4), c.Version)
	assert.Equal(t, 1, len(c.Header.fields))
	assert.Equal(t, uint16(1), c.Header.fields[0].tag)
	assert.Equal(t, uint16(8), c.Header.fields[0].length)
	assert.Equal(t, "TEST.GOKRB5", c.DefaultPrincipal.Realm)
	assert.Equal(t, "testuser1", c.DefaultPrincipal.PrincipalName.PrincipalNameString())
	assert.Equal(t, 3, len(c.Credentials))

	tgtpn := types.PrincipalName{
		NameType:   nametype.KRB_NT_SRV_INST,
		NameString: []string{"krbtgt", "TEST.GOKRB5"},
	}
	assert.True(t, c.Contains(tgtpn), "Cache does not contain TGT credential")

	httppn := types.PrincipalName{
		NameType:   nametype.KRB_NT_PRINCIPAL,
		NameString: []string{"HTTP", "host.test.gokrb5"},
	}
	assert.True(t, c.Contains(httppn), "Cache does not contain HTTP SPN credential")
}

func TestCCacheGetClientPrincipalName(t *testing.T) {
	t.Parallel()

	b, err := hex.DecodeString(fixture.Read(t, "../test/fixtures/gokrb5/ccache.hex"))
	require.NoError(t, err)

	c := new(CCache)

	require.NoError(t, c.Unmarshal(b))

	pn := types.PrincipalName{
		NameType:   nametype.KRB_NT_PRINCIPAL,
		NameString: []string{"testuser1"},
	}
	assert.Equal(t, pn, c.GetClientPrincipalName())
}

func TestCCacheGetClientCredentials(t *testing.T) {
	t.Parallel()

	b, err := hex.DecodeString(fixture.Read(t, "../test/fixtures/gokrb5/ccache.hex"))
	require.NoError(t, err)

	c := new(CCache)

	require.NoError(t, c.Unmarshal(b))

	pn := types.PrincipalName{
		NameType:   nametype.KRB_NT_PRINCIPAL,
		NameString: []string{"testuser1"},
	}

	cred := c.GetClientCredentials()
	assert.Equal(t, "TEST.GOKRB5", cred.Domain())
	assert.Equal(t, pn, cred.CName())
	assert.Equal(t, "testuser1", cred.UserName())
}

func TestCCacheGetClientRealm(t *testing.T) {
	t.Parallel()

	b, err := hex.DecodeString(fixture.Read(t, "../test/fixtures/gokrb5/ccache.hex"))
	require.NoError(t, err)

	c := new(CCache)

	require.NoError(t, c.Unmarshal(b))

	assert.Equal(t, "TEST.GOKRB5", c.GetClientRealm())
}

func TestCCacheGetEntry(t *testing.T) {
	t.Parallel()

	b, err := hex.DecodeString(fixture.Read(t, "../test/fixtures/gokrb5/ccache.hex"))
	require.NoError(t, err)

	c := new(CCache)

	require.NoError(t, c.Unmarshal(b))

	httppn := types.PrincipalName{
		NameType:   nametype.KRB_NT_PRINCIPAL,
		NameString: []string{"HTTP", "host.test.gokrb5"},
	}

	cred, ok := c.GetEntry(httppn)
	require.True(t, ok)
	assert.Equal(t, httppn, cred.Server.PrincipalName)
}

func TestCCacheGetEntries(t *testing.T) {
	t.Parallel()

	b, err := hex.DecodeString(fixture.Read(t, "../test/fixtures/gokrb5/ccache.hex"))
	require.NoError(t, err)

	c := new(CCache)

	require.NoError(t, c.Unmarshal(b))

	creds := c.GetEntries()
	assert.Equal(t, 2, len(creds))
}

func TestCCacheUnmarshalRejectsMalformedData(t *testing.T) {
	t.Parallel()

	valid, err := hex.DecodeString(fixture.Read(t, "../test/fixtures/gokrb5/ccache.hex"))
	require.NoError(t, err)

	testCases := []struct {
		name string
		have []byte
	}{
		{name: "Empty", have: []byte{}},
		{name: "FirstByteOnly", have: valid[:1]},
		{name: "VersionByteOnly", have: valid[:2]},
		{name: "TruncatedHeaderLength", have: valid[:3]},
		{name: "TruncatedHeaderField", have: valid[:6]},
		{name: "TruncatedDefaultPrincipal", have: valid[:20]},
		{name: "TruncatedMidCredential", have: valid[:len(valid)/2]},
		{name: "TruncatedOneByteShort", have: valid[:len(valid)-1]},
		{
			name: "NegativeLength",
			have: []byte{
				0x05, 0x04,
				0x00, 0x00,
				0x00, 0x00, 0x00, 0x01,
				0x00, 0x00, 0x00, 0x01,
				0xFF, 0xFF, 0xFF, 0xFF,
				0x41,
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var c CCache

			require.NotPanics(t, func() {
				assert.Error(t, c.Unmarshal(tc.have))
			})
		})
	}
}

func TestCCacheUnmarshalRejectsAnUnknownFormat(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		have     []byte
		expected string
	}{
		{name: "FirstByte", have: []byte{0x04, 0x04}, expected: "invalid credential cache data. First byte does not equal 5"},
		{name: "Version", have: []byte{0x05, 0x05}, expected: "invalid credential cache data. Keytab version is not within 1 to 4"},
		{name: "HeaderTag", have: []byte{0x05, 0x04, 0x00, 0x04, 0x00, 0x02, 0x00, 0x00}, expected: "invalid credential cache header found"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var c CCache

			assert.EqualError(t, c.Unmarshal(tc.have), tc.expected)
		})
	}
}

func TestLoadCCacheRejectsAShortFile(t *testing.T) {
	t.Parallel()

	name := filepath.Join(t.TempDir(), "krb5cc")
	require.NoError(t, os.WriteFile(name, []byte{0x05, 0x04}, 0o600))

	_, err := LoadCCache(name)

	assert.EqualError(t, err, "invalid credential cache data: file too short")
}

func TestCCacheUnmarshalRejectsImplausibleCounts(t *testing.T) {
	principal := []byte{
		0x00, 0x00, 0x00, 0x01,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
	}

	b := append(make([]byte, 0, 64), 0x05, 0x04, 0x00, 0x00)
	b = append(b, principal...)
	b = append(b, principal...)
	b = append(b, principal...)
	b = append(b, 0x00, 0x12)
	b = append(b, 0x00, 0x00, 0x00, 0x00)
	b = append(b, make([]byte, 16)...)
	b = append(b, 0x00)
	b = append(b, 0x00, 0x00, 0x00, 0x00)
	b = append(b, 0x7F, 0xFF, 0xFF, 0xFF)

	var c CCache

	var before, after runtime.MemStats

	runtime.GC()
	runtime.ReadMemStats(&before)

	require.NotPanics(t, func() {
		assert.Error(t, c.Unmarshal(b))
	})

	runtime.ReadMemStats(&after)

	assert.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(1<<20),
		"the address count was allocated before it was validated")
}
