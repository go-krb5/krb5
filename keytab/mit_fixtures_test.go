// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package keytab

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/types"
)

func TestUnmarshalShouldReadMITKeytabs(t *testing.T) {
	t.Parallel()

	for _, fixture := range loadMITKeytabs(t) {
		t.Run(fixture.Name, func(t *testing.T) {
			t.Parallel()

			b, err := base64.StdEncoding.DecodeString(fixture.File)
			require.NoError(t, err)

			kt := New()
			require.NoError(t, kt.Unmarshal(b))

			assert.Equal(t, uint8(2), kt.version)
			require.Len(t, kt.Entries, len(fixture.MIT))

			for i, expected := range fixture.MIT {
				t.Run(fmt.Sprintf("%d/%s/%d/%d", i, expected.Principal.Unparsed, expected.KVNO, expected.KeyType), func(t *testing.T) {
					assertMITKeytabEntry(t, expected, kt.Entries[i])
				})
			}
		})
	}
}

func TestLoadShouldReadMITKeytabs(t *testing.T) {
	t.Parallel()

	for _, fixture := range loadMITKeytabs(t) {
		t.Run(fixture.Name, func(t *testing.T) {
			t.Parallel()

			b, err := base64.StdEncoding.DecodeString(fixture.File)
			require.NoError(t, err)

			path := filepath.Join(t.TempDir(), fixture.Name+".keytab")
			require.NoError(t, os.WriteFile(path, b, 0o600))

			kt, err := Load(path)
			require.NoError(t, err)
			require.Len(t, kt.Entries, len(fixture.MIT))

			for i, expected := range fixture.MIT {
				assertMITKeytabEntry(t, expected, kt.Entries[i])
			}
		})
	}
}

func TestMarshalShouldReproduceMITKeytabs(t *testing.T) {
	t.Parallel()

	for _, fixture := range loadMITKeytabs(t) {
		t.Run(fixture.Name, func(t *testing.T) {
			t.Parallel()

			b, err := base64.StdEncoding.DecodeString(fixture.File)
			require.NoError(t, err)

			kt := New()
			require.NoError(t, kt.Unmarshal(b))

			out, err := kt.Marshal()
			require.NoError(t, err)

			assert.Equal(t, b, out)

			again := New()
			require.NoError(t, again.Unmarshal(out))
			assert.Equal(t, kt.Entries, again.Entries)
		})
	}
}

func TestGetEncryptionKeyShouldSelectMITKeytabEntries(t *testing.T) {
	t.Parallel()

	for _, fixture := range loadMITKeytabs(t) {
		t.Run(fixture.Name, func(t *testing.T) {
			t.Parallel()

			b, err := base64.StdEncoding.DecodeString(fixture.File)
			require.NoError(t, err)

			kt := New()
			require.NoError(t, kt.Unmarshal(b))

			for i, expected := range fixture.MIT {
				t.Run(fmt.Sprintf("%d/%s/%d/%d", i, expected.Principal.Unparsed, expected.KVNO, expected.KeyType), func(t *testing.T) {
					name := types.PrincipalName{NameType: expected.Principal.Type, NameString: expected.Principal.Components}

					key, kvno, err := kt.GetEncryptionKey(name, expected.Principal.Realm, int(expected.KVNO), expected.KeyType)
					require.NoError(t, err)

					assert.Equal(t, int(expected.KVNO), kvno)
					assert.Equal(t, expected.KeyType, key.KeyType)
					assert.Equal(t, hexDecode(t, expected.Key), key.KeyValue)

					latest := latestMITKeytabEntry(fixture.MIT, expected)

					key, kvno, err = kt.GetEncryptionKey(name, expected.Principal.Realm, 0, expected.KeyType)
					require.NoError(t, err)

					assert.Equal(t, int(latest.KVNO), kvno)
					assert.Equal(t, hexDecode(t, latest.Key), key.KeyValue)
				})
			}
		})
	}
}

type mitKeytabFixture struct {
	Name string           `json:"name"`
	File string           `json:"file"`
	MIT  []mitKeytabEntry `json:"mit"`
}

type mitKeytabEntry struct {
	Principal mitKeytabPrincipal `json:"principal"`
	KVNO      uint32             `json:"kvno"`
	Timestamp int64              `json:"timestamp"`
	KeyType   int32              `json:"key_type"`
	Key       string             `json:"key"`
}

type mitKeytabPrincipal struct {
	Type       int32    `json:"type"`
	Realm      string   `json:"realm"`
	Components []string `json:"components"`
	Unparsed   string   `json:"unparsed"`
}

func loadMITKeytabs(t *testing.T) []mitKeytabFixture {
	t.Helper()

	b, err := os.ReadFile("../test/testdata/mit/keytab.json")
	require.NoError(t, err)

	var fixture struct {
		Keytabs []mitKeytabFixture `json:"keytabs"`
	}

	require.NoError(t, json.Unmarshal(b, &fixture))
	require.NotEmpty(t, fixture.Keytabs)

	return fixture.Keytabs
}

func assertMITKeytabEntry(t *testing.T, expected mitKeytabEntry, actual entry) {
	t.Helper()

	assert.Equal(t, expected.Principal.Realm, actual.Principal.Realm)
	assert.Equal(t, expected.Principal.Components, actual.Principal.Components)
	assert.Equal(t, len(expected.Principal.Components), int(actual.Principal.NumComponents))
	assert.Equal(t, expected.Principal.Type, actual.Principal.NameType)
	assert.Equal(t, expected.Principal.Unparsed, actual.Principal.String())
	assert.Equal(t, time.Unix(expected.Timestamp, 0), actual.Timestamp)
	assert.Equal(t, expected.Timestamp, actual.Timestamp.Unix())
	assert.Equal(t, expected.KVNO, actual.KVNO)
	assert.Equal(t, uint8(expected.KVNO), actual.KVNO8) //nolint:gosec
	assert.Equal(t, expected.KeyType, actual.Key.KeyType)
	assert.Equal(t, hexDecode(t, expected.Key), actual.Key.KeyValue)
}

func latestMITKeytabEntry(entries []mitKeytabEntry, of mitKeytabEntry) (latest mitKeytabEntry) {
	for _, e := range entries {
		if e.Principal.Unparsed != of.Principal.Unparsed || e.KeyType != of.KeyType {
			continue
		}

		if e.KVNO > latest.KVNO || (e.KVNO == latest.KVNO && e.Timestamp > latest.Timestamp) {
			latest = e
		}
	}

	return latest
}

func hexDecode(t *testing.T, s string) []byte {
	t.Helper()

	b, err := hex.DecodeString(s)
	require.NoError(t, err)

	return b
}
