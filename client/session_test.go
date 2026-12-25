// SPDX-FileCopyrightText: 2019 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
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
	"github.com/go-krb5/krb5/keytab"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/test"
	"github.com/go-krb5/krb5/test/testdata"
	"github.com/go-krb5/krb5/types"
)

func TestMultiThreadedClientSession(t *testing.T) {
	test.Integration(t)

	b, err := hex.DecodeString(testdata.KEYTAB_TESTUSER1_TEST_GOKRB5)
	require.NoError(t, err)

	kt := keytab.New()
	require.NoError(t, kt.Unmarshal(b))

	c, _ := config.NewFromString(testdata.KRB5_CONF)

	addr := os.Getenv("TEST_KDC_ADDR")
	if addr == "" {
		addr = testdata.KDC_IP_TEST_GOKRB5
	}

	c.Realms[0].KDC = []string{addr + ":" + testdata.KDC_PORT_TEST_GOKRB5}
	cl := NewWithKeytab("testuser1", "TEST.GOKRB5", kt, c)

	require.NotNil(t, cl.Login())

	s, ok := cl.sessions.get("TEST.GOKRB5")
	require.True(t, ok)

	go func() {
		for {
			assert.NoError(t, cl.renewTGT(s))

			time.Sleep(time.Millisecond * 100)
		}
	}()

	var wg sync.WaitGroup
	wg.Add(10)

	for i := 0; i < 10; i++ {
		go func() {
			defer wg.Done()

			tgt, _, err := cl.sessionTGT("TEST.GOKRB5")
			if err != nil || tgt.Realm != "TEST.GOKRB5" {
				t.Logf("error getting session: %v", err)
			}

			_, _, _, r, _ := cl.sessionTimes("TEST.GOKRB5")
			fmt.Fprintf(io.Discard, "%v", r)
		}()

		time.Sleep(time.Second)
	}

	wg.Wait()
}

func TestClient_AutoRenew_Goroutine(t *testing.T) {
	test.Integration(t)

	// Tests that the auto renew of client credentials is not spawning goroutines out of control.
	addr := os.Getenv("TEST_KDC_ADDR")
	if addr == "" {
		addr = testdata.KDC_IP_TEST_GOKRB5
	}

	b, err := hex.DecodeString(testdata.KEYTAB_TESTUSER2_TEST_GOKRB5)
	require.NoError(t, err)

	kt := keytab.New()
	require.NoError(t, kt.Unmarshal(b))

	c, _ := config.NewFromString(testdata.KRB5_CONF)
	c.Realms[0].KDC = []string{addr + ":" + testdata.KDC_PORT_TEST_GOKRB5_SHORTTICKETS}
	c.LibDefaults.PreferredPreauthTypes = []int{int(etypeID.DES3_CBC_SHA1_KD)} // a preauth etype the KDC does not support. Test this does not cause renewal to fail.
	cl := NewWithKeytab("testuser2", "TEST.GOKRB5", kt, c)

	require.NotNil(t, cl.Login())

	n := runtime.NumGoroutine()

	for i := 0; i < 24; i++ {
		time.Sleep(time.Second * 5)

		_, endTime, _, _, err := cl.sessionTimes("TEST.GOKRB5")
		assert.NoError(t, err)

		require.False(t, time.Now().UTC().After(endTime))

		spn := "HTTP/host.test.gokrb5"

		tkt, key, err := cl.GetServiceTicket(spn)
		require.NoError(t, err)

		b, err := hex.DecodeString(testdata.HTTP_KEYTAB)
		require.NoError(t, err)

		skt := keytab.New()
		require.NoError(t, skt.Unmarshal(b))
		require.NoError(t, tkt.DecryptEncPart(skt, nil))
		assert.Equal(t, spn, tkt.SName.PrincipalNameString())
		assert.Equal(t, int32(18), key.KeyType)

		require.LessOrEqual(t, runtime.NumGoroutine(), n)
	}
}

func TestSessions_JSON(t *testing.T) {
	s := &sessions{
		Entries: make(map[string]*session),
	}

	for i := 0; i < 3; i++ {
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
// makes the FORWARDED KDC option honoured "only if the FORWARDABLE flag is set in the TGT", so a client that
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

// TestSessionShouldRetainTheTicketAddresses asserts the KDC reply's caddr survives into the session. A client
// cannot read its own TGT's EncTicketPart, which is encrypted under the KDC's key, so the reply is the only place
// it can learn whether its TGT is addressless; and MIT supplies addresses in a forwarding request only when the
// source TGT has them.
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

	want := types.NewSupportedETypesFromIDs([]int32{etypeID.AES256_CTS_HMAC_SHA1_96, etypeID.AES128_CTS_HMAC_SHA1_96})

	s := &session{}
	s.update(messages.Ticket{}, messages.EncKDCRepPart{})
	assert.True(t, s.supported().IsZero(), "a KDC that advertised nothing leaves the value unknown")

	s.update(messages.Ticket{}, messages.EncKDCRepPart{
		EncPAData: types.PADataSequence{want.PAData()},
	})
	assert.Equal(t, want, s.supported())
}

func TestSessionTGTDoesNotRenewARenewedTGTWithMostOfItsLifetimeLeft(t *testing.T) {
	t.Parallel()

	kdc := newCountingKDC(t)
	now := time.Now().UTC()

	// RFC 4120 Section 3.3.3.1: a renewed ticket keeps the original authtime.
	cl := renewedSessionClient(t, kdc.addr, now.Add(-72*time.Hour), now.Add(-time.Hour), now.Add(9*time.Hour))

	_, _, err := cl.sessionTGT(sessionTestRealm)
	require.NoError(t, err)
	assert.Zero(t, kdc.dials())
}

func TestSessionTGTReturnsTheCurrentTGTWhenRefreshingFails(t *testing.T) {
	t.Parallel()

	kdc := newCountingKDC(t)
	now := time.Now().UTC()

	cl := renewedSessionClient(t, kdc.addr, now.Add(-9*time.Hour), now.Add(-9*time.Hour), now.Add(30*time.Minute))

	tgt, _, err := cl.sessionTGT(sessionTestRealm)
	require.NoError(t, err)
	assert.Equal(t, sessionTestRealm, tgt.Realm)
	assert.NotZero(t, kdc.dials(), "a TGT this close to its end time must still be refreshed")
}

func TestSessionTGTFailsWhenRefreshingAnExpiredTGTFails(t *testing.T) {
	t.Parallel()

	kdc := newCountingKDC(t)
	now := time.Now().UTC()

	cl := renewedSessionClient(t, kdc.addr, now.Add(-11*time.Hour), now.Add(-11*time.Hour), now.Add(-time.Hour))

	_, _, err := cl.sessionTGT(sessionTestRealm)
	assert.Error(t, err)
}

const sessionTestRealm = "TEST.GOKRB5"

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

func renewedSessionClient(t *testing.T, kdcAddr string, authTime, startTime, endTime time.Time) *Client {
	t.Helper()

	c := config.New()
	c.LibDefaults.DefaultRealm = sessionTestRealm
	c.LibDefaults.NoAddresses = true
	c.LibDefaults.UDPPreferenceLimit = 1
	c.Realms = []config.Realm{{Realm: sessionTestRealm, KDC: []string{kdcAddr}}}

	cl := NewWithPassword("testuser", sessionTestRealm, "passwordvalue", c)

	cl.sessions.update(&session{
		realm:     sessionTestRealm,
		authTime:  authTime,
		startTime: startTime,
		endTime:   endTime,
		renewTill: endTime,
		tgt: messages.Ticket{
			Realm: sessionTestRealm,
			SName: types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "krbtgt/"+sessionTestRealm),
		},
		sessionKey: types.EncryptionKey{KeyType: etypeID.AES256_CTS_HMAC_SHA1_96, KeyValue: make([]byte, 32)},
		flags:      types.NewKrbFlags(),
	})

	return cl
}
