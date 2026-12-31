// SPDX-FileCopyrightText: 2019 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/config"
	"github.com/go-krb5/krb5/iana/addrtype"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/iana/flags"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
)

func TestSessionsJSON(t *testing.T) {
	s := &sessions{
		Entries: make(map[string]*session),
	}

	for i := range 3 {
		realm := fmt.Sprintf("test%d", i)
		e := &session{
			realm:                realm,
			authTime:             time.Unix(int64(0+i), 0).UTC(),
			endTime:              time.Unix(int64(10+i), 0).UTC(),
			renewTill:            time.Unix(int64(20+i), 0).UTC(),
			sessionKeyExpiration: time.Unix(int64(30+i), 0).UTC(),
		}
		s.Entries[realm] = e
	}

	j, err := s.JSON()
	assert.NoError(t, err)

	expected := `[
  {
    "Realm": "test0",
    "AuthTime": "1970-01-01T00:00:00Z",
    "EndTime": "1970-01-01T00:00:10Z",
    "RenewTill": "1970-01-01T00:00:20Z",
    "SessionKeyExpiration": "1970-01-01T00:00:30Z"
  },
  {
    "Realm": "test1",
    "AuthTime": "1970-01-01T00:00:01Z",
    "EndTime": "1970-01-01T00:00:11Z",
    "RenewTill": "1970-01-01T00:00:21Z",
    "SessionKeyExpiration": "1970-01-01T00:00:31Z"
  },
  {
    "Realm": "test2",
    "AuthTime": "1970-01-01T00:00:02Z",
    "EndTime": "1970-01-01T00:00:12Z",
    "RenewTill": "1970-01-01T00:00:22Z",
    "SessionKeyExpiration": "1970-01-01T00:00:32Z"
  }
]`
	assert.Equal(t, expected, j)
}

// TestSessionShouldRetainTheTicketFlags asserts the TGT's flags survive into the session. RFC 4120 Section 3.3
// makes the FORWARDED KDC option honored "only if the FORWARDABLE flag is set in the TGT", so a client that
// discards them cannot tell whether delegation is possible without asking the KDC and being refused.
func TestSessionShouldRetainTheTicketFlags(t *testing.T) {
	t.Parallel()

	forwardableFlags := types.NewKrbFlags()
	types.SetFlag(&forwardableFlags, flags.Forwardable)

	s := &session{}
	s.update(messages.Ticket{}, messages.EncKDCRepPart{Flags: forwardableFlags})
	assert.True(t, s.forwardable())

	s.update(messages.Ticket{}, messages.EncKDCRepPart{Flags: types.NewKrbFlags()})
	assert.False(t, s.forwardable())
}

func TestSessionShouldRetainTheTicketAddresses(t *testing.T) {
	t.Parallel()

	s := &session{}
	s.update(messages.Ticket{}, messages.EncKDCRepPart{})
	assert.False(t, s.addressed())

	s.update(messages.Ticket{}, messages.EncKDCRepPart{
		CAddr: []types.HostAddress{{AddrType: addrtype.IPv4, Address: []byte{10, 0, 0, 1}}},
	})
	assert.True(t, s.addressed())
}

// TestSessionShouldRetainTheKDCSupportedEncryptionTypes asserts the KDC's PA-SUPPORTED-ENCTYPES advertisement
// survives into the session. MS-KILE Section 3.3.5.7.4 has a client requesting a forwardable TGT build its own
// advertisement from what the KDC and the application server both support, and this is the KDC half; a client that
// discards it can only ever advertise half the intersection.
func TestSessionShouldRetainTheKDCSupportedEncryptionTypes(t *testing.T) {
	t.Parallel()

	expected := types.NewSupportedETypesFromIDs([]int32{etypeID.AES256_CTS_HMAC_SHA1_96, etypeID.AES128_CTS_HMAC_SHA1_96})

	s := &session{}
	s.update(messages.Ticket{}, messages.EncKDCRepPart{})
	assert.True(t, s.supported().IsZero(), "a KDC that advertised nothing leaves the value unknown")

	s.update(messages.Ticket{}, messages.EncKDCRepPart{
		EncPAData: types.PADataSequence{expected.PAData()},
	})
	assert.Equal(t, expected, s.supported())
}

func TestSessionTGTRefreshesOnlyWhenItHasTo(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name            string
		authTime        time.Duration
		startTime       time.Duration
		endTime         time.Duration
		renewTill       time.Duration
		expectedRefresh bool
		expectedErr     string
	}{
		// RFC 4120 Section 3.3.3.1: a renewed ticket keeps the original authtime.
		{name: "RenewedWithMostOfItsLifetimeLeft", authTime: -72 * time.Hour, startTime: -time.Hour, endTime: 9 * time.Hour},
		{name: "CloseToItsEndTime", authTime: -9 * time.Hour, startTime: -9 * time.Hour, endTime: 30 * time.Minute, expectedRefresh: true},
		{name: "Expired", authTime: -11 * time.Hour, startTime: -11 * time.Hour, endTime: -time.Hour, expectedRefresh: true, expectedErr: "failed sending AS_REQ to KDC"},
		{name: "ExpiredButRenewable", authTime: -11 * time.Hour, startTime: -11 * time.Hour, endTime: -time.Hour, renewTill: 72 * time.Hour, expectedRefresh: true, expectedErr: "failed sending AS_REQ to KDC"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			kdc := newCountingKDC(t)
			now := time.Now().UTC()

			cl := renewedSessionClient(t, kdc.addr, now.Add(tc.authTime), now.Add(tc.startTime), now.Add(tc.endTime), now.Add(max(tc.endTime, tc.renewTill)))

			tgt, _, err := cl.sessionTGT(sessionTestRealm)

			assert.Equal(t, tc.expectedRefresh, kdc.dials() > 0)

			if tc.expectedErr != "" {
				assert.ErrorContains(t, err, tc.expectedErr)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, sessionTestRealm, tgt.Realm)
		})
	}
}

type countingKDC struct {
	addr string
	n    atomic.Int32
}

func (k *countingKDC) dials() int32 {
	return k.n.Load()
}

func newCountingKDC(t *testing.T) *countingKDC {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	t.Cleanup(func() { _ = ln.Close() })

	k := &countingKDC{addr: ln.Addr().String()}

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}

			k.n.Add(1)

			_ = c.Close()
		}
	}()

	return k
}

func renewedSessionClient(t *testing.T, kdcAddr string, authTime, startTime, endTime, renewTill time.Time) *Client {
	t.Helper()

	c := config.New()
	c.LibDefaults.DefaultRealm = sessionTestRealm
	c.LibDefaults.NoAddresses = true
	c.LibDefaults.UDPPreferenceLimit = 1
	c.Realms = []config.Realm{{Realm: sessionTestRealm, KDC: []string{kdcAddr}}}

	cl := NewWithPassword("testuser", sessionTestRealm, "passwordvalue", c)

	require.NoError(t, cl.sessions.add(&session{
		realm:     sessionTestRealm,
		authTime:  authTime,
		startTime: startTime,
		endTime:   endTime,
		renewTill: renewTill,
		tgt: messages.Ticket{
			Realm: sessionTestRealm,
			SName: types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "krbtgt/"+sessionTestRealm),
		},
		sessionKey: types.EncryptionKey{KeyType: etypeID.AES256_CTS_HMAC_SHA1_96, KeyValue: make([]byte, 32)},
		flags:      types.NewKrbFlags(),
	}, cl.sessions.current()))

	return cl
}
