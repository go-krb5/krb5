// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package types

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/iana/nametype"
)

func TestNewAuthenticatorShouldNotReuseATime(t *testing.T) {
	t.Parallel()

	const (
		goroutines = 8
		each       = 5000
	)

	cname := NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "testuser1")
	times := make([][]int64, goroutines)

	var wg sync.WaitGroup

	for i := range goroutines {
		wg.Go(func() {
			for range each {
				a, err := NewAuthenticator("TEST.GOKRB5", cname)
				if !assert.NoError(t, err) {
					return
				}

				times[i] = append(times[i], a.CTime.Unix()*1e6+int64(a.Cusec))
			}
		})
	}

	wg.Wait()

	seen := make(map[int64]struct{}, goroutines*each)

	for _, ts := range times {
		for _, v := range ts {
			seen[v] = struct{}{}
		}
	}

	assert.Len(t, seen, goroutines*each)
}

func TestAuthenticatorClockNext(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 1, 1, 0, 0, 0, 999999000, time.UTC)

	var now time.Time

	c := authenticatorClock{now: func() time.Time { return now }}

	steps := []struct {
		name     string
		now      time.Time
		expected time.Time
	}{
		{"ShouldFollowTheClock", start, start},
		{"ShouldMoveOnWhenTheClockHasNotAndCarryIntoTheSecond", start, start.Add(time.Microsecond)},
		{"ShouldMoveOnWhenTheClockIsBehindTheLastTime", start, start.Add(2 * time.Microsecond)},
		{"ShouldMoveOnWhenTheClockHasMovedLessThanAMicrosecond", start.Add(2*time.Microsecond + 1), start.Add(3 * time.Microsecond)},
		{"ShouldFollowTheClockOnceItIsAhead", start.Add(time.Minute), start.Add(time.Minute)},
		{"ShouldFollowAClockThatWasSetBack", start, start},
	}

	for _, s := range steps {
		now = s.now

		assert.Equal(t, s.expected, c.next(), s.name)
	}
}

func TestAuthenticatorClockNextShouldReadTheClockWhileHoldingTheLock(t *testing.T) {
	t.Parallel()

	var (
		c    authenticatorClock
		held bool
	)

	c.now = func() time.Time {
		held = !c.mux.TryLock()
		if !held {
			c.mux.Unlock()
		}

		return time.Now()
	}

	c.next()

	assert.True(t, held)
}

func TestNewAuthenticatorShouldCarryTheCurrentTime(t *testing.T) {
	t.Parallel()

	a, err := NewAuthenticator("TEST.GOKRB5", NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "testuser1"))
	require.NoError(t, err)

	assert.WithinDuration(t, time.Now(), a.CTime, 2*time.Second)
	assert.Equal(t, time.UTC, a.CTime.Location())
	assert.Equal(t, a.CTime.Nanosecond()/1000, a.Cusec)
}
