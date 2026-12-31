// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/iana/flags"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
)

// Cache for service tickets held by the client.
//
// MS-KILE §3.1.1.3 (INFO / FULL): service tickets are kept here. The TGTs are in the sessions of the client.
type Cache struct {
	Entries map[string]CacheEntry
	// ASVS v5.0.0-15.4.1 (L3 / FULL): the entries are only accessed while holding this lock.
	mux sync.RWMutex

	// How often the cache was cleared. What was requested before must not be added after it.
	epoch uint64
}

// CacheEntry holds details for a cache entry.
type CacheEntry struct {
	SPN string
	// ASVS v5.0.0-14.2.6 (L3 / FULL): the ticket is left out of the JSON for diagnostics.
	Ticket    messages.Ticket `json:"-"`
	AuthTime  time.Time
	StartTime time.Time
	EndTime   time.Time
	RenewTill time.Time
	// ASVS v5.0.0-14.2.6 (L3 / FULL): the key is left out of the JSON for diagnostics.
	// ASVS v5.0.0-16.2.5 (L2 / FULL): the key can't get into a log with the JSON for diagnostics.
	SessionKey types.EncryptionKey `json:"-"`

	// SupportedETypes are the encryption types the application server advertised in the PA-SUPPORTED-ENCTYPES
	// pre-authentication data of the TGS-REP that issued this ticket, or zero if it advertised none. MS-KILE
	// Section 3.3.5.7.4 has a client requesting a forwardable TGT for that server build its own
	// PA-SUPPORTED-ENCTYPES from what the KDC and that server both support; this is the server half.
	//
	// Excluded from the JSON rendering, like Ticket and SessionKey, so that Client.Diagnostics keeps the output
	// it had before delegation existed.
	SupportedETypes types.SupportedETypes `json:"-"`

	// TicketFlags are the flags the KDC reported for this ticket in the TGS-REP. The client cannot read them from
	// the ticket itself, which is encrypted to the service, so the reply is the only source. Excluded from the
	// JSON rendering for the same reason as the fields above.
	TicketFlags asn1.BitString `json:"-"`

	// Whether every cross-realm ticket on the way to the realm that issued this ticket has OK-AS-DELEGATE.
	okAsDelegatePath bool
}

// NewCache creates a new client ticket cache instance.
//
// MS-KILE §3.2.3 (MUST / FULL): the ticket cache is empty at the start.
func NewCache() *Cache {
	return &Cache{
		Entries: map[string]CacheEntry{},
	}
}

func (c *Cache) getEntry(spn string) (CacheEntry, bool) {
	c.mux.RLock()
	defer c.mux.RUnlock()

	e, ok := c.Entries[spn]

	return e, ok
}

func (c *Cache) getTicket(tkt messages.Ticket) (CacheEntry, bool) {
	e, ok := c.getEntry(tkt.SName.PrincipalNameString())

	return e, ok && e.Ticket.Realm == tkt.Realm && bytes.Equal(e.Ticket.EncPart.Cipher, tkt.EncPart.Cipher)
}

// JSON returns information about the cached service tickets in a JSON format.
func (c *Cache) JSON() (string, error) {
	c.mux.RLock()
	defer c.mux.RUnlock()

	keys := slices.Sorted(maps.Keys(c.Entries))

	es := make([]CacheEntry, len(keys))

	for i, k := range keys {
		es[i] = c.Entries[k]
	}

	b, err := json.MarshalIndent(&es, "", "  ")
	if err != nil {
		return "", err
	}

	return string(b), nil
}

func (c *Cache) current() uint64 {
	c.mux.RLock()
	defer c.mux.RUnlock()

	return c.epoch
}

func (c *Cache) add(e CacheEntry, epoch uint64) bool {
	c.mux.Lock()
	defer c.mux.Unlock()

	// ASVS v5.0.0-7.4.1 (L1 / FULL): a ticket that was requested before the client was destroyed, or logged in as
	// someone else, isn't kept.
	if c.epoch != epoch {
		return false
	}

	c.Entries[e.SPN] = e

	return true
}

func (c *Cache) addEntry(tkt messages.Ticket, authTime, startTime, endTime, renewTill time.Time, sessionKey types.EncryptionKey, supported types.SupportedETypes, ticketFlags asn1.BitString, okAsDelegatePath bool) CacheEntry {
	spn := tkt.SName.PrincipalNameString()

	c.mux.Lock()
	defer c.mux.Unlock()

	c.Entries[spn] = CacheEntry{
		SPN:        spn,
		Ticket:     tkt,
		AuthTime:   authTime,
		StartTime:  startTime,
		EndTime:    endTime,
		RenewTill:  renewTill,
		SessionKey: sessionKey,

		SupportedETypes: supported,
		TicketFlags:     ticketFlags,

		okAsDelegatePath: okAsDelegatePath,
	}

	return c.Entries[spn]
}

// ASVS v5.0.0-7.4.1 (L1 / FULL): the tickets for services are removed when the client is destroyed or logs in as
// someone else.
// ASVS v5.0.0-14.2.2 (L2 / PARTIAL): the tickets and their keys are only removed here, so one that has expired stays
// until another replaces it.
func (c *Cache) clear() {
	c.mux.Lock()
	defer c.mux.Unlock()

	c.epoch++

	for k := range c.Entries {
		delete(c.Entries, k)
	}
}

// RemoveEntry removes the cache entry for the defined SPN.
func (c *Cache) RemoveEntry(spn string) {
	c.mux.Lock()
	defer c.mux.Unlock()

	delete(c.Entries, spn)
}

// GetCachedTicket returns a ticket from the cache for the SPN.
// Only a ticket that is currently valid will be returned.
func (cl *Client) GetCachedTicket(spn string) (messages.Ticket, types.EncryptionKey, bool) {
	if e, ok := cl.cache.getEntry(spn); ok {
		// If within time window of ticket return it.
		//
		// ASVS v5.0.0-9.2.1 (L1 / FULL): a cached ticket is only used between its start and end times.
		// RFC4120 §2.2 (MUST / NONE): an invalid ticket has to be validated by the KDC before use. The INVALID flag of
		// a ticket, which one from a credential cache can have, is not looked at, and nothing sends a request with the
		// VALIDATE option.
		// RFC4120 §2.4 (MUST / NONE): a postdated ticket has to be validated by the KDC before use. It is used as it is
		// once its start time has passed.
		// RFC4120 §3.2.2 (MAY / FULL): a ticket is used again until it expires.
		if time.Now().UTC().After(e.StartTime) && time.Now().UTC().Before(e.EndTime) {
			cl.Log("ticket received from cache for %s", spn)
			return e.Ticket, e.SessionKey, true
		} else if time.Now().UTC().Before(e.RenewTill) {
			// RFC4120 §2.3 (INFO / NONE): a ticket has to be renewed before it expires. This is only tried after that,
			// which the KDC refuses, and then a new ticket is requested.
			e, err := cl.renewTicket(e)
			if err != nil {
				return e.Ticket, e.SessionKey, false
			}

			return e.Ticket, e.SessionKey, true
		}
	}

	var (
		tkt messages.Ticket
		key types.EncryptionKey
	)

	return tkt, key, false
}

func (cl *Client) renewTicket(e CacheEntry) (CacheEntry, error) {
	spn := e.Ticket.SName

	o := cl.origin()
	o.okAsDelegate = e.okAsDelegatePath

	_, _, _, err := cl.requestTicket(spn, e.Ticket.Realm, e.Ticket, e.SessionKey, true, o)
	if err != nil {
		return e, err
	}

	e, ok := cl.cache.getEntry(e.Ticket.SName.PrincipalNameString())
	if !ok {
		return e, errors.New("ticket was not added to cache")
	}

	cl.Log("ticket renewed for %s (EndTime: %v)", spn.PrincipalNameString(), e.EndTime)

	return e, nil
}

// OKAsDelegate reports whether the cached service ticket for the principal given was issued with the
// OK-AS-DELEGATE flag, which RFC 4120 Section 2.8 defines and MS-KILE Section 3.3.1.1 has the KDC set when the
// service account is trusted for delegation. If the service is in another realm, every cross-realm ticket on the way to
// it needs the flag as well, as RFC 5896 Section 5 requires.
//
// A ticket that is not cached reports false. The flag gates handing a service the client's whole identity, so an
// unknown answer is treated as a refusal rather than as permission. That includes a ticket from a credential cache
// which doesn't have the cross-realm tickets for it.
//
// ASVS v5.0.0-13.2.2 (L2 / FULL): a service only counts as trusted with delegation if the KDC flagged its ticket, and
// those of the realms on the way.
//
// RFC5896 §5 (MUST / FULL): the flag is required of the service ticket and of all cross-realm tickets on the way to it.
//
// ASVS v5.0.0-16.5.3 (L2 / FULL): a ticket that isn't in the cache counts as one without the flag.
func (cl *Client) OKAsDelegate(spn types.PrincipalName) bool {
	e, ok := cl.cache.getEntry(spn.PrincipalNameString())
	if !ok {
		return false
	}

	return e.okAsDelegate()
}

// OKAsDelegateTicket is OKAsDelegate for the ticket given, and reports false if the cache has another one for its
// service, such as after a renewal.
//
// ASVS v5.0.0-15.4.2 (L3 / FULL): the answer is for the ticket that is sent, even if the cache changes in between.
func (cl *Client) OKAsDelegateTicket(tkt messages.Ticket) bool {
	e, ok := cl.cache.getTicket(tkt)

	return ok && e.okAsDelegate()
}

func (cl *Client) okAsDelegateTGT(tgt messages.Ticket) bool {
	if cl.sessions.okAsDelegate(tgt) {
		return true
	}

	e, ok := cl.cache.getTicket(tgt)
	if n := tgt.SName.NameString; !ok || len(n) != 2 || n[0] != tgsName {
		return false
	}

	// The ticket of the home realm doesn't need the flag.
	if tgt.SName.NameString[1] == tgt.Realm {
		return e.okAsDelegatePath
	}

	return e.okAsDelegate()
}

func (e CacheEntry) okAsDelegate() bool {
	return e.okAsDelegatePath && types.IsFlagSet(&e.TicketFlags, flags.OKAsDelegate)
}
