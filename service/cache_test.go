// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/types"
)

func TestIsReplayAcceptsOnceAndRejectsAfter(t *testing.T) {
	t.Parallel()

	c := newTestCache()
	sname := types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "HTTP/host.test.gokrb5")
	a := testAuthenticator("testuser", "TEST.GOKRB5", time.Now().UTC())

	assert.False(t, c.IsReplay(sname, testSRealm, a), "the first presentation is not a replay")
	assert.True(t, c.IsReplay(sname, testSRealm, a), "the second presentation of the same authenticator is a replay")
	assert.True(t, c.IsReplay(sname, testSRealm, a), "and so is the third")
}

func TestIsReplayIsAtomicUnderConcurrency(t *testing.T) {
	t.Parallel()

	const (
		rounds     = 200
		goroutines = 64
	)

	c := newTestCache()
	sname := types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "HTTP/host.test.gokrb5")

	worst := 0

	for round := range rounds {
		a := testAuthenticator("raceuser", "TEST.GOKRB5", time.Now().UTC().Add(time.Duration(round)*time.Millisecond))

		var (
			wg      sync.WaitGroup
			mu      sync.Mutex
			fresh   int
			release = make(chan struct{})
		)

		for range goroutines {
			wg.Go(func() {
				<-release

				if !c.IsReplay(sname, testSRealm, a) {
					mu.Lock()
					fresh++
					mu.Unlock()
				}
			})
		}

		close(release)
		wg.Wait()

		worst = max(worst, fresh)
	}

	assert.Equal(t, 1, worst,
		"%d concurrent presentations of one authenticator were accepted as fresh; exactly one is correct", worst)
}

func TestIsReplayDistinguishesPrincipals(t *testing.T) {
	t.Parallel()

	type presentation struct {
		sname  string
		srealm string
		crealm string
	}

	testCases := []struct {
		name   string
		cname  string
		first  presentation
		second presentation
	}{
		{
			name:   "ClientRealms",
			cname:  "collide",
			first:  presentation{sname: "HTTP/host.test.gokrb5", srealm: testSRealm, crealm: "REALM-A.GOKRB5"},
			second: presentation{sname: "HTTP/host.test.gokrb5", srealm: testSRealm, crealm: "REALM-B.GOKRB5"},
		},
		{
			name:   "Services",
			cname:  "evicteduser",
			first:  presentation{sname: "HTTP/one.test.gokrb5", srealm: testSRealm, crealm: "TEST.GOKRB5"},
			second: presentation{sname: "HTTP/two.test.gokrb5", srealm: testSRealm, crealm: "TEST.GOKRB5"},
		},
		{
			// RFC 4120 Section 3.2.3: a server may be "registered in multiple realms, with different keys in each", so
			// the same name in two realms is two service principals, not one.
			name:   "ServiceRealms",
			cname:  "crossrealmuser",
			first:  presentation{sname: "HTTP/host.test.gokrb5", srealm: "REALM-A.GOKRB5", crealm: "TEST.GOKRB5"},
			second: presentation{sname: "HTTP/host.test.gokrb5", srealm: "REALM-B.GOKRB5", crealm: "TEST.GOKRB5"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			c := newTestCache()
			ct := time.Now().UTC()

			isReplay := func(p presentation) bool {
				return c.IsReplay(types.NewPrincipalName(nametype.KRB_NT_SRV_INST, p.sname), p.srealm, testAuthenticator(tc.cname, p.crealm, ct))
			}

			require.False(t, isReplay(tc.first), "the first presentation is not a replay")
			require.False(t, isReplay(tc.second), "a different principal is a different presentation, not a replay")

			assert.True(t, isReplay(tc.first), "the first entry must survive the second being recorded")
			assert.True(t, isReplay(tc.second))
		})
	}
}

func TestClearOldEntriesShouldKeepWhatCanStillBeAccepted(t *testing.T) {
	t.Parallel()

	const skew = 5 * time.Minute

	testCases := []struct {
		name      string
		time      time.Duration
		presented time.Duration
		kept      bool
	}{
		{"ShouldKeepACurrentEntry", 0, 0, true},
		{"ShouldRemoveAnExpiredEntry", -time.Hour, -time.Hour, false},
		{"ShouldKeepAnEntryFromAClientWhoseClockIsAhead", -2 * time.Minute, -6 * time.Minute, true},
		{"ShouldRemoveAnEntryFromAClientWhoseClockIsAheadOnceItsTimeExpires", -6 * time.Minute, -10 * time.Minute, false},
		{"ShouldKeepAnEntryJustPresentedWhoseTimeHasExpired", -6 * time.Minute, 0, true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			c := newTestCache()
			sname := types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "HTTP/host.test.gokrb5")
			now := time.Now().UTC()
			a := testAuthenticator("testuser", "TEST.GOKRB5", now.Add(tc.time))

			require.False(t, c.IsReplay(sname, testSRealm, a))

			for _, ce := range c.entries {
				for k, e := range ce.replayMap {
					e.presentedTime = now.Add(tc.presented)
					ce.replayMap[k] = e
				}
			}

			c.ClearOldEntries(skew)

			assert.Equal(t, tc.kept, c.IsReplay(sname, testSRealm, a))
		})
	}
}

func TestIsReplayIsRaceFree(t *testing.T) {
	t.Parallel()

	c := newTestCache()
	sname := types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "HTTP/host.test.gokrb5")

	var wg sync.WaitGroup

	for i := range 32 {
		wg.Add(1)

		go func(i int) {
			defer wg.Done()

			for j := range 32 {
				a := testAuthenticator(fmt.Sprintf("user%d", i), "TEST.GOKRB5",
					time.Now().UTC().Add(time.Duration(j)*time.Millisecond))
				c.IsReplay(sname, testSRealm, a)
			}
		}(i)
	}

	wg.Wait()
}

func TestClientKeyDoesNotCollideAcrossNameAndRealm(t *testing.T) {
	t.Parallel()

	a := clientKey(types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "user@REALM-B.GOKRB5"), "")
	b := clientKey(types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "user"), "REALM-B.GOKRB5")

	assert.NotEqual(t, a, b, "a name containing the separator must not collide with a name plus realm")
}

func TestIsReplayShouldRefuseTheTimeOfAnAuthenticatorRecordedWithoutAHash(t *testing.T) {
	t.Parallel()

	sname := types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "HTTP/host.test.gokrb5")
	a := testAuthenticator("testuser", "TEST.GOKRB5", time.Now().UTC())

	c := newTestCache()
	c.AddEntry(sname, testSRealm, a)
	assert.True(t, c.isReplay(sname, testSRealm, a, authenticatorHash{1}, true))

	c = newTestCache()
	require.False(t, c.isReplay(sname, testSRealm, a, authenticatorHash{1}, true))
	assert.True(t, c.IsReplay(sname, testSRealm, a))
}

func TestIsReplayShouldTellEveryAuthenticatorWithTheSameTimeApart(t *testing.T) {
	t.Parallel()

	c := newTestCache()
	sname := types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "HTTP/host.test.gokrb5")
	a := testAuthenticator("testuser", "TEST.GOKRB5", time.Now().UTC())

	for _, replay := range []bool{false, true} {
		for i := range byte(4) {
			assert.Equal(t, replay, c.isReplay(sname, testSRealm, a, authenticatorHash{i + 1}, true))
		}
	}
}

func newTestCache() *Cache {
	return &Cache{entries: make(map[string]clientEntries)}
}

func testAuthenticator(cname, crealm string, ct time.Time) types.Authenticator {
	return types.Authenticator{
		CName:  types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, cname),
		CRealm: crealm,
		CTime:  ct,
		Cusec:  12345,
	}
}
