// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package credentials

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/x/encoding/asn1"

	flagsbits "github.com/go-krb5/krb5/iana/flags"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/internal/fixture"
	"github.com/go-krb5/krb5/types"
)

func TestMarshalRoundTrip(t *testing.T) {
	t.Parallel()

	b, err := hex.DecodeString(fixture.Read(t, "../test/fixtures/gokrb5/ccache.hex"))
	require.NoError(t, err, "decode test data")

	c := new(CCache)
	require.NoError(t, c.Unmarshal(b), "unmarshal test ccache")

	marshaled, err := c.Marshal()
	require.NoError(t, err, "marshal ccache")

	assert.Equal(t, b, marshaled, "marshaled bytes must equal the original")
}

func TestMarshalRoundTripOfACredential(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name    string
		version uint8
		flags   asn1.BitString
	}{
		{name: "V3", version: 3, flags: types.NewKrbFlags()},
		{name: "V4WithUnsetTicketFlags", version: 4},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			const realm = "TEST.GOKRB5"

			now := time.Unix(1700000000, 0)
			pn := types.PrincipalName{NameType: 1, NameString: []string{"testuser"}}
			c := &CCache{
				Version:          tc.version,
				DefaultPrincipal: principal{Realm: realm, PrincipalName: pn},
			}
			c.AddCredential(&Credential{
				Client:      principal{Realm: realm, PrincipalName: pn},
				Server:      principal{Realm: realm, PrincipalName: types.PrincipalName{NameType: 2, NameString: []string{"krbtgt", realm}}},
				Key:         types.EncryptionKey{KeyType: 18, KeyValue: []byte{1, 2, 3, 4, 5, 6, 7, 8}},
				AuthTime:    now,
				StartTime:   now,
				EndTime:     now,
				RenewTill:   now,
				TicketFlags: tc.flags,
				Ticket:      []byte{0xaa, 0xbb, 0xcc},
			})

			b, err := c.Marshal()
			require.NoError(t, err, "marshal ccache")

			c2 := new(CCache)
			require.NoError(t, c2.Unmarshal(b), "unmarshal ccache")

			b2, err := c2.Marshal()
			require.NoError(t, err, "re-marshal ccache")

			assert.Equal(t, b, b2, "marshal must survive an unmarshal/marshal round trip")
			require.Len(t, c2.Credentials, 1, "expected one credential")
			assert.Equal(t, int32(18), c2.Credentials[0].Key.KeyType, "key type must round-trip")
			assert.Len(t, c2.Credentials[0].TicketFlags.Bytes, 4, "ticket flags must round-trip as a fixed 4 bytes")
			assert.Empty(t, c2.Credentials[0].AuthData, "authorization data must round-trip empty")
			assert.Equal(t, []byte{0xaa, 0xbb, 0xcc}, c2.Credentials[0].Ticket, "ticket bytes must round-trip intact")
		})
	}
}

func TestTicketFlagsShouldUseTheByteOrderOfTheCacheVersion(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		version uint8
		order   binary.AppendByteOrder
	}{
		{1, binary.NativeEndian},
		{2, binary.NativeEndian},
		{3, binary.BigEndian},
		{4, binary.BigEndian},
	}

	for _, tc := range testCases {
		t.Run(fmt.Sprintf("v%d", tc.version), func(t *testing.T) {
			t.Parallel()

			const realm = "TEST.GOKRB5"

			now := time.Unix(1700000000, 0)
			pn := types.PrincipalName{NameType: 1, NameString: []string{"testuser"}}

			flags := types.NewKrbFlags()
			types.SetFlag(&flags, flagsbits.Forwardable)
			types.SetFlag(&flags, flagsbits.Renewable)
			types.SetFlag(&flags, flagsbits.Initial)
			types.SetFlag(&flags, flagsbits.PreAuthent)

			c := NewV4CCache()
			c.Version = tc.version
			c.SetDefaultPrincipal(principal{Realm: realm, PrincipalName: pn})
			c.AddCredential(&Credential{
				Client:      principal{Realm: realm, PrincipalName: pn},
				Server:      principal{Realm: realm, PrincipalName: types.PrincipalName{NameType: 2, NameString: []string{"krbtgt", realm}}},
				Key:         types.EncryptionKey{KeyType: 18, KeyValue: []byte{1, 2, 3, 4, 5, 6, 7, 8}},
				AuthTime:    now,
				StartTime:   now,
				EndTime:     now,
				RenewTill:   now,
				TicketFlags: flags,
				Ticket:      []byte{0xaa, 0xbb, 0xcc},
			})

			b, err := c.Marshal()
			require.NoError(t, err)

			tail := 4 + 4 + 4 + 3 + 4
			require.Greater(t, len(b), tail+4)

			assert.Equal(t, tc.order.AppendUint32(nil, binary.BigEndian.Uint32(flags.Bytes)), b[len(b)-tail-4:len(b)-tail])

			c2 := new(CCache)
			require.NoError(t, c2.Unmarshal(b))
			require.Len(t, c2.Credentials, 1)

			actual := c2.Credentials[0].TicketFlags
			assert.Equal(t, flags.Bytes, actual.Bytes)

			for _, f := range []int{flagsbits.Forwardable, flagsbits.Renewable, flagsbits.Initial, flagsbits.PreAuthent} {
				assert.True(t, types.IsFlagSet(&actual, f))
			}

			assert.False(t, types.IsFlagSet(&actual, flagsbits.Proxiable))
		})
	}
}

// RFC 4120 Section 5.4.2.
func TestMarshalWritesZeroForTimesThatAreNotSet(t *testing.T) {
	t.Parallel()

	now := time.Unix(1796555525, 0).UTC()

	have := NewV4CCache()
	have.AddCredential(&Credential{AuthTime: now, EndTime: now.Add(time.Hour)})

	b, err := have.Marshal()
	require.NoError(t, err)

	actual := new(CCache)
	require.NoError(t, actual.Unmarshal(b))
	require.Len(t, actual.Credentials, 1)

	assert.Equal(t, now, actual.Credentials[0].AuthTime.UTC())
	assert.Equal(t, now.Add(time.Hour), actual.Credentials[0].EndTime.UTC())
	assert.Zero(t, actual.Credentials[0].StartTime.Unix())
	assert.Zero(t, actual.Credentials[0].RenewTill.Unix())
}

func TestMarshalRoundTripKeepsTimesAfter2038(t *testing.T) {
	t.Parallel()

	const realm = "TEST.GOKRB5"

	auth := time.Date(2037, time.December, 31, 0, 0, 0, 0, time.UTC)
	end := time.Date(2040, time.January, 1, 0, 0, 0, 0, time.UTC)
	renew := time.Date(2105, time.June, 1, 0, 0, 0, 0, time.UTC)

	pn := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "renewer")
	c := NewV4CCache()
	c.SetDefaultPrincipal(NewPrincipal(pn, realm))
	c.AddCredential(&Credential{
		Client:      NewPrincipal(pn, realm),
		Server:      NewPrincipal(types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "krbtgt/"+realm), realm),
		Key:         types.EncryptionKey{KeyType: 18, KeyValue: []byte{1, 2, 3, 4, 5, 6, 7, 8}},
		AuthTime:    auth,
		StartTime:   auth,
		EndTime:     end,
		RenewTill:   renew,
		TicketFlags: types.NewKrbFlags(),
		Ticket:      []byte{0x61, 0x00},
	})

	b, err := c.Marshal()
	require.NoError(t, err)

	var back CCache

	require.NoError(t, back.Unmarshal(b))
	require.Len(t, back.Credentials, 1)
	assert.True(t, auth.Equal(back.Credentials[0].AuthTime), "authtime %v", back.Credentials[0].AuthTime)
	assert.True(t, end.Equal(back.Credentials[0].EndTime), "endtime %v", back.Credentials[0].EndTime)
	assert.True(t, renew.Equal(back.Credentials[0].RenewTill), "renew-till %v", back.Credentials[0].RenewTill)
}
