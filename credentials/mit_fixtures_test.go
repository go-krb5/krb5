// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package credentials

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/types"
)

func TestMITCCacheLoad(t *testing.T) {
	t.Parallel()

	for _, f := range mitCCacheFixtures(t) {
		t.Run(f.Name, func(t *testing.T) {
			t.Parallel()

			path := filepath.Join(t.TempDir(), "ccache")
			require.NoError(t, os.WriteFile(path, f.file(t), 0o600))

			c, err := LoadCCache(path)
			require.NoError(t, err)

			assert.Equal(t, f.version(), c.Version)
			f.MIT.Principal.assertEqual(t, c.DefaultPrincipal, "default principal")
			require.Len(t, c.Credentials, len(f.MIT.Credentials))
		})
	}
}

func TestMITCCacheCredentials(t *testing.T) {
	t.Parallel()

	for _, f := range mitCCacheFixtures(t) {
		t.Run(f.Name, func(t *testing.T) {
			t.Parallel()

			c := f.parse(t)
			require.Len(t, c.Credentials, len(f.MIT.Credentials))

			for i, expected := range f.MIT.Credentials {
				actual := c.Credentials[i]
				msg := "credential " + strconv.Itoa(i) + " for " + expected.Server.Unparsed

				expected.Client.assertEqual(t, actual.Client, msg+": client")
				expected.Server.assertEqual(t, actual.Server, msg+": server")
				assert.Equal(t, expected.KeyType, actual.Key.KeyType, msg+": key type")
				assert.Equal(t, mitHex(t, expected.Key), nonNil(actual.Key.KeyValue), msg+": key")
				assert.Equal(t, expected.AuthTime, actual.AuthTime.Unix(), msg+": authtime")
				assert.Equal(t, expected.StartTime, actual.StartTime.Unix(), msg+": starttime")
				assert.Equal(t, expected.EndTime, actual.EndTime.Unix(), msg+": endtime")
				assert.Equal(t, expected.RenewTill, actual.RenewTill.Unix(), msg+": renew_till")
				assert.Equal(t, expected.IsSKey, actual.IsSKey, msg+": is_skey")
				assert.Equal(t, mitHex(t, expected.Ticket), nonNil(actual.Ticket), msg+": ticket")
				assert.Equal(t, mitHex(t, expected.SecondTicket), nonNil(actual.SecondTicket), msg+": second ticket")

				require.Len(t, actual.Addresses, len(expected.Addresses), msg+": addresses")

				for j, a := range expected.Addresses {
					assert.Equal(t, a.Type, actual.Addresses[j].AddrType, msg+": address type")
					assert.Equal(t, mitHex(t, a.Value), nonNil(actual.Addresses[j].Address), msg+": address")
				}

				require.Len(t, actual.AuthData, len(expected.AuthData), msg+": authdata")

				for j, a := range expected.AuthData {
					assert.Equal(t, a.Type, actual.AuthData[j].ADType, msg+": authdata type")
					assert.Equal(t, mitHex(t, a.Value), nonNil(actual.AuthData[j].ADData), msg+": authdata")
				}
			}
		})
	}
}

func TestMITCCacheTicketFlags(t *testing.T) {
	t.Parallel()

	for _, f := range mitCCacheFixtures(t) {
		t.Run(f.Name, func(t *testing.T) {
			t.Parallel()

			c := f.parse(t)
			require.Len(t, c.Credentials, len(f.MIT.Credentials))

			for i, expected := range f.MIT.Credentials {
				actual := c.Credentials[i]
				msg := "credential " + strconv.Itoa(i) + " for " + expected.Server.Unparsed

				require.Len(t, actual.TicketFlags.Bytes, 4, msg)
				assert.Equal(t, expected.Flags, binary.BigEndian.Uint32(actual.TicketFlags.Bytes), msg+": flags as a big-endian bit string")

				var expectedBits, actualBits []int

				for bit := range 32 {
					if expected.Flags&(uint32(1)<<(31-bit)) != 0 {
						expectedBits = append(expectedBits, bit)
					}

					if types.IsFlagSet(&actual.TicketFlags, bit) {
						actualBits = append(actualBits, bit)
					}
				}

				assert.Equal(t, expectedBits, actualBits, msg+": flags set")
			}
		})
	}
}

func TestMITCCacheConfigEntries(t *testing.T) {
	t.Parallel()

	for _, f := range mitCCacheFixtures(t) {
		t.Run(f.Name, func(t *testing.T) {
			t.Parallel()

			c := f.parse(t)

			var (
				expected []string
				configs  int
			)

			for _, cred := range f.MIT.Credentials {
				if cred.Server.isConfig() {
					configs++

					continue
				}

				expected = append(expected, cred.Server.Unparsed)
			}

			require.Positive(t, configs, "MIT writes at least one krb5_ccache_conf_data entry")

			actual := make([]string, 0, len(expected))

			for _, cred := range c.GetEntries() {
				actual = append(actual, mitUnparse(cred.Server))
			}

			assert.Equal(t, expected, actual)
		})
	}
}

func TestMITCCacheLookups(t *testing.T) {
	t.Parallel()

	for _, f := range mitCCacheFixtures(t) {
		t.Run(f.Name, func(t *testing.T) {
			t.Parallel()

			c := f.parse(t)

			f.MIT.Principal.assertEqual(t, principal{Realm: c.GetClientRealm(), PrincipalName: c.GetClientPrincipalName()}, "client")

			creds := c.GetClientCredentials()
			f.MIT.Principal.assertEqual(t, principal{Realm: creds.Realm(), PrincipalName: creds.CName()}, "client credentials")

			for _, expected := range f.MIT.Credentials {
				if expected.Server.isConfig() {
					continue
				}

				name := types.PrincipalName{NameType: expected.Server.Type, NameString: expected.Server.Components}

				assert.True(t, c.Contains(name), expected.Server.Unparsed)

				actual, ok := c.GetEntry(name)
				require.True(t, ok, expected.Server.Unparsed)
				expected.Server.assertEqual(t, actual.Server, expected.Server.Unparsed)
				assert.Equal(t, mitHex(t, expected.Ticket), actual.Ticket, expected.Server.Unparsed)
				assert.Equal(t, mitHex(t, expected.Key), actual.Key.KeyValue, expected.Server.Unparsed)
			}
		})
	}
}

func TestMITCCacheMarshalRoundTrip(t *testing.T) {
	t.Parallel()

	for _, f := range mitCCacheFixtures(t) {
		t.Run(f.Name, func(t *testing.T) {
			t.Parallel()

			c := f.parse(t)

			b, err := c.Marshal()
			require.NoError(t, err)

			again := new(CCache)
			require.NoError(t, again.Unmarshal(b))
			assert.Equal(t, c, again)

			b2, err := again.Marshal()
			require.NoError(t, err)
			assert.Equal(t, b, b2)
		})
	}
}

func TestMITCCacheMarshalMatchesMIT(t *testing.T) {
	t.Parallel()

	for _, f := range mitCCacheFixtures(t) {
		t.Run(f.Name, func(t *testing.T) {
			t.Parallel()

			c := f.parse(t)

			b, err := c.Marshal()
			require.NoError(t, err)
			assert.Equal(t, hex.EncodeToString(f.file(t)), hex.EncodeToString(b))
		})
	}
}

type mitCCacheFixture struct {
	Name string `json:"name"`
	File string `json:"file"`
	MIT  struct {
		Principal   mitPrincipal          `json:"principal"`
		Credentials []mitCCacheCredential `json:"credentials"`
	} `json:"mit"`
}

type mitPrincipal struct {
	Type       int32    `json:"type"`
	Realm      string   `json:"realm"`
	Components []string `json:"components"`
	Unparsed   string   `json:"unparsed"`
}

type mitCCacheCredential struct {
	Client       mitPrincipal  `json:"client"`
	Server       mitPrincipal  `json:"server"`
	KeyType      int32         `json:"key_type"`
	Key          string        `json:"key"`
	AuthTime     int64         `json:"authtime"`
	StartTime    int64         `json:"starttime"`
	EndTime      int64         `json:"endtime"`
	RenewTill    int64         `json:"renew_till"`
	IsSKey       bool          `json:"is_skey"`
	Flags        uint32        `json:"flags"`
	Addresses    []mitTypedHex `json:"addresses"`
	AuthData     []mitTypedHex `json:"authdata"`
	Ticket       string        `json:"ticket"`
	SecondTicket string        `json:"second_ticket"`
}

type mitTypedHex struct {
	Type  int32  `json:"type"`
	Value string `json:"value"`
}

func mitCCacheFixtures(t *testing.T) []mitCCacheFixture {
	t.Helper()

	b, err := os.ReadFile("../test/fixtures/mit/ccache.json")
	require.NoError(t, err)

	var doc struct {
		Caches []mitCCacheFixture `json:"caches"`
	}

	require.NoError(t, json.Unmarshal(b, &doc))
	require.NotEmpty(t, doc.Caches)

	if isNativeEndianLittle() {
		return doc.Caches
	}

	caches := doc.Caches[:0]

	for _, f := range doc.Caches {
		if v := f.version(); v != 1 && v != 2 {
			caches = append(caches, f)
		}
	}

	return caches
}

func (f mitCCacheFixture) file(t *testing.T) []byte {
	t.Helper()

	b, err := base64.StdEncoding.DecodeString(f.File)
	require.NoError(t, err)

	return b
}

func (f mitCCacheFixture) parse(t *testing.T) *CCache {
	t.Helper()

	c := new(CCache)
	require.NoError(t, c.Unmarshal(f.file(t)))

	return c
}

func (f mitCCacheFixture) version() uint8 {
	if v, err := strconv.ParseUint(strings.TrimPrefix(f.Name, "v"), 10, 8); err == nil && strings.HasPrefix(f.Name, "v") {
		return uint8(v)
	}

	return 4
}

func (p mitPrincipal) assertEqual(t *testing.T, actual principal, msg string) {
	t.Helper()

	assert.Equal(t, p.Realm, actual.Realm, msg+": realm")
	assert.Equal(t, p.Components, actual.PrincipalName.NameString, msg+": components")
	assert.Equal(t, p.Type, actual.PrincipalName.NameType, msg+": name type")
}

func (p mitPrincipal) isConfig() bool {
	return p.Realm == "X-CACHECONF:" && len(p.Components) > 0 && p.Components[0] == "krb5_ccache_conf_data"
}

func mitUnparse(p principal) string {
	escape := strings.NewReplacer(`\`, `\\`, `/`, `\/`, `@`, `\@`, "\n", `\n`, "\t", `\t`, "\b", `\b`, "\x00", `\0`)

	parts := make([]string, len(p.PrincipalName.NameString))
	for i, s := range p.PrincipalName.NameString {
		parts[i] = escape.Replace(s)
	}

	return strings.Join(parts, "/") + "@" + strings.NewReplacer(`\`, `\\`, `@`, `\@`).Replace(p.Realm)
}

func mitHex(t *testing.T, s string) []byte {
	t.Helper()

	b, err := hex.DecodeString(s)
	require.NoError(t, err)

	return b
}

func nonNil(b []byte) []byte {
	if b == nil {
		return []byte{}
	}

	return b
}
