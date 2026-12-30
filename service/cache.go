// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"crypto/sha256"
	"fmt"
	"sync"
	"time"

	"github.com/go-krb5/krb5/types"
)

// Replay cache is required as specified in RFC 4120 section 3.2.3.

// Cache for tickets received from clients keyed by fully qualified client name. Used to track replay of tickets.
type Cache struct {
	entries map[string]clientEntries
	// ASVS v5.0.0-15.4.1 (L3 / FULL): the entries are only accessed while holding this lock.
	mux sync.RWMutex
}

type clientEntries struct {
	replayMap map[replayKey]replayCacheEntry
	seqNumber int64
	subKey    types.EncryptionKey
}

// RFC4120 §3.2.3 (MUST / FULL): an authenticator is remembered by the names of the server and the client and by its
// time with the microseconds.
type replayKey struct {
	cTime      time.Time
	sName      string
	sRealm     string
	anyService bool
}

type authenticatorHash [sha256.Size]byte

func newAuthenticatorHash(ed types.EncryptedData) authenticatorHash {
	// ASVS v5.0.0-11.4.1 (L1 / FULL): authenticators are told apart with SHA-256.
	// ASVS v5.0.0-11.4.3 (L2 / FULL): a client can't make two authenticators with the same hash.
	return sha256.Sum256(ed.Cipher)
}

type replayCacheEntry struct {
	presentedTime time.Time
	hash          authenticatorHash
	others        map[authenticatorHash]struct{}
}

func (e replayCacheEntry) has(h authenticatorHash) bool {
	if e.hash == h {
		return true
	}

	_, ok := e.others[h]

	return ok
}

func clientKey(cname types.PrincipalName, crealm string) string {
	// ASVS v5.0.0-6.8.1 (L2 / FULL): a client is identified with its realm, and the quotes prevent two clients from
	// having the same key.
	return fmt.Sprintf("%q@%q", cname.PrincipalNameString(), crealm)
}

func newReplayKey(sname types.PrincipalName, srealm string, a types.Authenticator) replayKey {
	return replayKey{
		cTime:  a.CTime.Add(time.Duration(a.Cusec) * time.Microsecond).UTC(),
		sName:  sname.PrincipalNameString(),
		sRealm: srealm,
	}
}

func newAnyServiceKey(a types.Authenticator) replayKey {
	k := newReplayKey(types.PrincipalName{}, "", a)
	k.anyService = true

	return k
}

func (c *Cache) getClientEntries(cname types.PrincipalName, crealm string) (clientEntries, bool) {
	ce, ok := c.entries[clientKey(cname, crealm)]

	return ce, ok
}

func setJanitorInterval(d time.Duration) time.Duration {
	// ASVS v5.0.0-2.2.1 (L1 / FULL): an interval that would disable the protection is replaced.
	if d <= 0 {
		d = defaultJanitorInterval
	}

	for {
		current := janitorInterval.Load()
		if int64(d) <= current {
			return time.Duration(current)
		}

		// ASVS v5.0.0-15.4.1 (L3 / FULL): the interval is read and changed atomically.
		if janitorInterval.CompareAndSwap(current, int64(d)) {
			return d
		}
	}
}

// GetReplayCache returns a pointer to the Cache singleton.
//
// d is the age at which a presentation is retired, and how often the janitor looks for one to retire; see
// ClearOldEntries for how the age is counted. Callers share one cache, so the longest duration any of them has asked for
// is the one in force; see setJanitorInterval.
func GetReplayCache(d time.Duration) *Cache {
	setJanitorInterval(d)

	// Create a singleton of the ReplayCache and start a background thread to regularly clean out old entries.
	//
	// ASVS v5.0.0-15.4.1 (L3 / FULL): the cache is only created once.
	once.Do(func() {
		// MS-KILE §3.4.3 (MUST / FULL): the replay cache is empty at the start.
		replayCache = Cache{
			entries: make(map[string]clientEntries),
		}

		go func() {
			for {
				// The interval is read each pass rather than captured, so a caller arriving later with a wider
				// clock skew is honored by the janitor already running.
				d := time.Duration(janitorInterval.Load())

				time.Sleep(d)
				replayCache.ClearOldEntries(d)
			}
		}()
	})

	return &replayCache
}

// AddEntry adds an entry to the Cache, recording that a was presented to the service named by sname in srealm.
//
// sname and srealm must identify the service principal whose key decrypted the ticket, not the service the ticket
// claims in its unencrypted portion; see IsReplay.
func (c *Cache) AddEntry(sname types.PrincipalName, srealm string, a types.Authenticator) {
	c.mux.Lock()
	defer c.mux.Unlock()

	c.addEntry(sname, srealm, a, authenticatorHash{})
}

func (c *Cache) addEntry(sname types.PrincipalName, srealm string, a types.Authenticator, h authenticatorHash) {
	ce, ok := c.getClientEntries(a.CName, a.CRealm)
	if !ok {
		ce = clientEntries{replayMap: make(map[replayKey]replayCacheEntry)}
	}

	ce.record(newReplayKey(sname, srealm, a), h)

	if h != (authenticatorHash{}) {
		ce.record(newAnyServiceKey(a), h)
	}

	ce.seqNumber = a.SeqNumber
	ce.subKey = a.SubKey

	// clientEntries is a value, so the sequence number and subkey above are set on a copy of it. Storing it back
	// is what makes them observable; the replay map alone survives without this because a map is a reference.
	c.entries[clientKey(a.CName, a.CRealm)] = ce
}

func (ce clientEntries) record(k replayKey, h authenticatorHash) {
	e, ok := ce.replayMap[k]

	switch {
	case !ok:
		e.hash = h
	case !e.has(h):
		if e.others == nil {
			e.others = make(map[authenticatorHash]struct{})
		}

		e.others[h] = struct{}{}
	}

	e.presentedTime = time.Now().UTC()
	ce.replayMap[k] = e
}

// ClearOldEntries clears entries from the Cache whose authenticator has a time, and was presented, longer ago than the
// duration provided, which must be no shorter than the clock skew allowed.
//
// RFC 4120 Section 3.2.3 has the cache "remember any authenticator presented within the allowable clock skew",
// https://www.rfc-editor.org/rfc/rfc4120#section-3.2.3, and that skew is measured from the authenticator's own time. An
// authenticator from a client whose clock is ahead is still acceptable when that long has passed since it was presented.
// The time it was presented is considered as well so that an entry cannot be cleared as soon as it is recorded, while
// a copy whose time was checked just before it ran out is still to be looked up.
func (c *Cache) ClearOldEntries(d time.Duration) {
	c.mux.Lock()
	defer c.mux.Unlock()

	now := time.Now().UTC()

	for ke, ce := range c.entries {
		for k, e := range ce.replayMap {
			// ASVS v5.0.0-6.8.3 (L2 / FULL): an entry is only removed when its authenticator is no longer accepted.
			// RFC4120 §3.2.3 (MUST / FULL): an entry is kept for as long as its authenticator is within the clock skew.
			if now.Sub(k.cTime) > d && now.Sub(e.presentedTime) > d {
				delete(ce.replayMap, k)
			}
		}

		if len(ce.replayMap) == 0 {
			delete(c.entries, ke)
		}
	}
}

// IsReplay tests if the Authenticator provided has already been presented to the service named by sname in srealm
// within the duration defined. If this is not a replay the entry is added to the cache for tracking.
//
// sname and srealm must identify the service principal whose key decrypted the ticket the authenticator arrived in,
// which is the ticket's SName and Realm only where those chose the key. A ticket's unencrypted portion is covered
// by no checksum, so keying the cache on what it claims would let a captured AP_REQ be replayed indefinitely by
// rewriting the claim; see service.VerifyAPREQ, which resolves this before calling.
//
// Any two authenticators from one client with the same time, to the microsecond, are taken to be the same one, as RFC
// 4120 Section 3.2.3 describes: https://www.rfc-editor.org/rfc/rfc4120#section-3.2.3
func (c *Cache) IsReplay(sname types.PrincipalName, srealm string, a types.Authenticator) bool {
	return c.isReplay(sname, srealm, a, authenticatorHash{}, false)
}

// ASVS v5.0.0-6.8.3 (L2 / FULL): an authenticator is only accepted once by a process.
func (c *Cache) isReplay(sname types.PrincipalName, srealm string, a types.Authenticator, h authenticatorHash, distinct bool) bool {
	k := newReplayKey(sname, srealm, a)

	c.mux.Lock()
	// ASVS v5.0.0-15.4.2 (L3 / FULL): the check and the recording are under one lock, so of two copies sent at the same
	// time only one is accepted.
	defer c.mux.Unlock()

	var replay bool

	if ce, ok := c.getClientEntries(a.CName, a.CRealm); ok {
		// ASVS v5.0.0-6.8.3 (L2 / FULL): the name of the service in a ticket isn't protected, so a copy of an
		// authenticator is refused whatever name it comes with. The names of an account can share a key.
		if e, ok := ce.replayMap[newAnyServiceKey(a)]; ok && h != (authenticatorHash{}) && e.has(h) {
			return true
		}

		if e, ok := ce.replayMap[k]; ok {
			if e.has(h) {
				return true
			}

			replay = !distinct || e.has(authenticatorHash{})
		}
	}

	c.addEntry(sname, srealm, a, h)

	return replay
}
