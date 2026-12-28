// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package service provides server side integrations for Kerberos authentication.
package service

import (
	"crypto/sha256"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-krb5/krb5/types"
)

// Replay cache is required as specified in RFC 4120 section 3.2.3.

// Cache for tickets received from clients keyed by fully qualified client name. Used to track replay of tickets.
type Cache struct {
	entries map[string]clientEntries
	// ASVS v5.0.0-15.4.1: Shared state is synchronized. The entries are only accessed while holding this lock.
	mux sync.RWMutex
}

// clientEntries holds entries of client details sent to the service.
type clientEntries struct {
	replayMap map[replayKey]replayCacheEntry
	seqNumber int64
	subKey    types.EncryptionKey
}

// replayKey identifies one presentation of an authenticator to one service.
//
// RFC 4120 Section 3.2.3 has the cache "store at least the server name, along with the client name, time, and
// microsecond fields from the recently-seen authenticators, and if a matching tuple is found, the KRB_AP_ERR_REPEAT
// error is returned". The client name and realm choose the clientEntries this is looked up in; the rest of that
// tuple is here.
//
// The server name and realm are part of the key rather than of the value. The same section requires that losing
// track of a presentation reject rather than admit; "If a server loses track of authenticators presented within
// the allowable clock skew, it MUST reject all requests until the clock skew interval has passed"; and a value can
// be displaced by the next presentation under a different server name where a key cannot.
//
// ASVS v5.0.0-6.8.3: A ticket cannot be replayed to a service. These are the fields that RFC 4120 has a replay
// identified by.
type replayKey struct {
	cTime  time.Time
	sName  string
	sRealm string
}

// authenticatorHash tells apart authenticators that share a replayKey. The zero value stands for an authenticator whose
// ciphertext was not given to the cache.
type authenticatorHash [sha256.Size]byte

// newAuthenticatorHash hashes the ciphertext an authenticator arrived in.
//
// The ciphertext must already have been decrypted and its integrity verified. Only then can nobody without the session
// key present the same authenticator under another ciphertext, and so under another hash. The encryption type and key
// version that accompany the ciphertext have no such protection and are left out.
func newAuthenticatorHash(ed types.EncryptedData) authenticatorHash {
	// ASVS v5.0.0-11.4.1, v5.0.0-11.4.3: The hash is an approved one that is collision resistant.
	return sha256.Sum256(ed.Cipher)
}

// Cache entry tracking when a presentation was last added, so that ClearOldEntries can retire it, and the hashes of the
// authenticators presented under its replayKey. More than one is rare, so only the first is held in the entry itself.
//
// The hashes are part of the value rather than of the key because the cache is shared by services that tell
// authenticators with the same time apart and services that do not, and each must see what the other recorded.
type replayCacheEntry struct {
	presentedTime time.Time
	hash          authenticatorHash
	others        map[authenticatorHash]struct{}
}

// has reports whether the entry holds h.
func (e replayCacheEntry) has(h authenticatorHash) bool {
	if e.hash == h {
		return true
	}

	_, ok := e.others[h]

	return ok
}

// clientKey identifies the client an entry belongs to.
func clientKey(cname types.PrincipalName, crealm string) string {
	// ASVS v5.0.0-6.8.1: A client is identified with its realm, and the quotes prevent two clients from having the same
	// key.
	return fmt.Sprintf("%q@%q", cname.PrincipalNameString(), crealm)
}

// newReplayKey identifies the presentation of the authenticator to the service named by sname in srealm.
//
// The name is compared by its components only, as PrincipalName.Equal does, because RFC 4120 Section 6.2 makes the
// name type insignificant when comparing principal names.
func newReplayKey(sname types.PrincipalName, srealm string, a types.Authenticator) replayKey {
	return replayKey{
		cTime:  a.CTime.Add(time.Duration(a.Cusec) * time.Microsecond).UTC(),
		sName:  sname.PrincipalNameString(),
		sRealm: srealm,
	}
}

// getClientEntries returns the entries held for a client. The caller must hold at least the read lock.
func (c *Cache) getClientEntries(cname types.PrincipalName, crealm string) (clientEntries, bool) {
	ce, ok := c.entries[clientKey(cname, crealm)]

	return ce, ok
}

var (
	// MISS ASVS v5.0.0-6.8.3: An assertion should only be used once. The cache is in the memory of one process, so a
	// replay to another instance, or after a restart, isn't detected within the clock skew.
	//
	// MISS ASVS v5.0.0-15.2.2: The cache has no limit. A client with a valid ticket can make it grow by authenticating
	// often, until entries expire.
	replayCache     Cache
	once            sync.Once
	janitorInterval atomic.Int64
)

// defaultJanitorInterval is the interval used when a caller asks for a non-positive one. It matches the floor
// Settings.MaxClockSkew applies, because an entry has to outlive the skew it is protecting against.
const defaultJanitorInterval = 5 * time.Minute

// setJanitorInterval raises the janitor's interval to d and returns the interval now in force.
//
// A non-positive d is floored: zero would turn the janitor into a busy loop taking the cache's write lock and
// retiring every entry the moment it was recorded, which is no replay protection at all. The interval only ever
// grows, because the cache is a process-wide singleton and an entry must outlive the clock skew of every service
// sharing it; letting a service with a narrower skew shorten it would retire presentations that are still
// replayable against a service with a wider one.
func setJanitorInterval(d time.Duration) time.Duration {
	// ASVS v5.0.0-2.2.1: An interval that would disable the protection is replaced.
	if d <= 0 {
		d = defaultJanitorInterval
	}

	for {
		current := janitorInterval.Load()
		if int64(d) <= current {
			return time.Duration(current)
		}

		// ASVS v5.0.0-15.4.1, v5.0.0-15.4.2: The interval is read and changed atomically.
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
	// ASVS v5.0.0-15.4.1: The cache is only created once.
	once.Do(func() {
		replayCache = Cache{
			entries: make(map[string]clientEntries),
		}

		go func() {
			for {
				// The interval is read each pass rather than captured, so a caller arriving later with a wider
				// clock skew is honoured by the janitor already running.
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

// addEntry records an authenticator against its client. The caller must hold the write lock.
func (c *Cache) addEntry(sname types.PrincipalName, srealm string, a types.Authenticator, h authenticatorHash) {
	ce, ok := c.getClientEntries(a.CName, a.CRealm)
	if !ok {
		ce = clientEntries{replayMap: make(map[replayKey]replayCacheEntry)}
	}

	k := newReplayKey(sname, srealm, a)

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

	ce.seqNumber = a.SeqNumber
	ce.subKey = a.SubKey

	// clientEntries is a value, so the sequence number and subkey above are set on a copy of it. Storing it back
	// is what makes them observable; the replay map alone survives without this because a map is a reference.
	c.entries[clientKey(a.CName, a.CRealm)] = ce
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
			// ASVS v5.0.0-6.8.3: An entry is only removed when its authenticator is no longer accepted.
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

// isReplay is IsReplay for an authenticator whose ciphertext hashes to h. When distinct is true an authenticator is
// only a replay of one with the same hash, or of one with the same time that was recorded without a hash, since
// nothing shows that to be a different authenticator.
//
// An authenticator seen for the first time is recorded even when it is refused for having the time of another, so
// that it cannot be captured and then presented to a service that does tell them apart.
//
// ASVS v5.0.0-6.8.3: An authenticator is only accepted once.
func (c *Cache) isReplay(sname types.PrincipalName, srealm string, a types.Authenticator, h authenticatorHash, distinct bool) bool {
	k := newReplayKey(sname, srealm, a)

	c.mux.Lock()
	// ASVS v5.0.0-15.4.2: The check and the recording happen under one lock, so of two copies sent at the same time
	// only one is accepted.
	defer c.mux.Unlock()

	var replay bool

	if ce, ok := c.getClientEntries(a.CName, a.CRealm); ok {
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
