// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/iana/flags"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/krberror"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
)

type sessions struct {
	Entries map[string]*session
	// ASVS v5.0.0-15.4.1 (L3 / FULL): the map of sessions is only accessed while holding this lock.
	mux sync.RWMutex
}

func (s *sessions) destroy() {
	s.mux.Lock()
	defer s.mux.Unlock()

	for k, e := range s.Entries {
		e.destroy()
		delete(s.Entries, k)
	}
}

func (s *sessions) update(sess *session) {
	s.mux.Lock()
	defer s.mux.Unlock()
	// if a session already exists for this, cancel its auto renew.
	if i, ok := s.Entries[sess.realm]; ok {
		if i != sess {
			// Session in the sessions cache is not the same as one provided.
			// Cancel the one in the cache and add this one.
			i.mux.Lock()
			defer i.mux.Unlock()

			if i.cancel != nil {
				i.cancel <- true
			}

			s.Entries[sess.realm] = sess

			return
		}
	}
	// No session for this realm was found so just add it.
	s.Entries[sess.realm] = sess
}

func (s *sessions) get(realm string) (*session, bool) {
	s.mux.RLock()
	defer s.mux.RUnlock()

	sess, ok := s.Entries[realm]

	return sess, ok
}

func (s *sessions) okAsDelegate(tgt messages.Ticket) bool {
	s.mux.RLock()
	defer s.mux.RUnlock()

	for _, sess := range s.Entries {
		if _, held, _, ok := sess.tgtPath(); held.Realm == tgt.Realm && bytes.Equal(held.EncPart.Cipher, tgt.EncPart.Cipher) {
			return ok
		}
	}

	return false
}

type session struct {
	realm                string
	authTime             time.Time
	startTime            time.Time
	endTime              time.Time
	renewTill            time.Time
	tgt                  messages.Ticket
	sessionKey           types.EncryptionKey
	sessionKeyExpiration time.Time
	flags                asn1.BitString
	addresses            types.HostAddresses
	supportedETypes      types.SupportedETypes
	cancel               chan bool

	// Whether the ticket was issued by another realm than the one it is for, and whether it and every such ticket that it
	// was obtained with has OK-AS-DELEGATE. The latter is always true for the ticket of the home realm.
	crossRealm   bool
	okAsDelegate bool

	mux sync.RWMutex
}

// ASVS v5.0.0-14.2.6 (L3 / FULL): only the realm and the times of a session are output, not its key or ticket.
type jsonSession struct {
	Realm                string
	AuthTime             time.Time
	EndTime              time.Time
	RenewTill            time.Time
	SessionKeyExpiration time.Time
}

func (cl *Client) addSession(tgt messages.Ticket, dep messages.EncKDCRepPart, okAsDelegate bool) {
	if len(tgt.SName.NameString) == 0 || strings.ToLower(tgt.SName.NameString[0]) != tgsName {
		// Not a TGT.
		return
	}

	s := newSession(tgt.SName.NameString[len(tgt.SName.NameString)-1], tgt, dep)
	s.crossRealm = true
	s.okAsDelegate = okAsDelegate && types.IsFlagSet(&dep.Flags, flags.OKAsDelegate)

	cl.startSession(s)
}

func (cl *Client) addHomeSession(realm string, tgt messages.Ticket, dep messages.EncKDCRepPart) {
	s := newSession(realm, tgt, dep)
	s.okAsDelegate = true

	cl.startSession(s)
}

func newSession(realm string, tgt messages.Ticket, dep messages.EncKDCRepPart) *session {
	// RFC4120 §3.1.5 (INFO / FULL): the ticket, the session key, the times, the flags and the addresses are stored for
	// later use.
	// RFC4120 §3.1.5 (MAY / PARTIAL): key-expiration is only shown by Diagnostics, and last-req is not used, so the
	// user is not told that the password is about to expire.
	return &session{
		realm:                realm,
		authTime:             dep.AuthTime,
		startTime:            dep.StartTime,
		endTime:              dep.EndTime,
		renewTill:            dep.RenewTill,
		tgt:                  tgt,
		sessionKey:           dep.Key,
		sessionKeyExpiration: dep.KeyExpiration,
		flags:                dep.Flags,
		supportedETypes:      types.SupportedETypesFromPAData(dep.EncPAData),
		addresses:            types.HostAddresses(dep.CAddr),
	}
}

func (cl *Client) startSession(s *session) {
	realm, _, endTime, _, _ := s.timeDetails()

	cl.sessions.update(s)
	cl.enableAutoSessionRenewal(s)
	cl.Log("TGT session added for %s (EndTime: %v)", realm, endTime)
}

func (s *session) update(tgt messages.Ticket, dep messages.EncKDCRepPart) {
	s.mux.Lock()
	defer s.mux.Unlock()

	s.authTime = dep.AuthTime
	s.startTime = dep.StartTime
	s.endTime = dep.EndTime
	s.renewTill = dep.RenewTill
	s.tgt = tgt
	s.sessionKey = dep.Key
	s.sessionKeyExpiration = dep.KeyExpiration
	s.flags = dep.Flags
	s.okAsDelegate = s.okAsDelegate && (!s.crossRealm || types.IsFlagSet(&dep.Flags, flags.OKAsDelegate))
	s.supportedETypes = types.SupportedETypesFromPAData(dep.EncPAData)
	s.addresses = types.HostAddresses(dep.CAddr)
}

func (s *session) destroy() {
	s.mux.Lock()
	defer s.mux.Unlock()

	if s.cancel != nil {
		// ASVS v5.0.0-7.4.1 (L1 / FULL): the renewal is stopped, so that the session doesn't continue in the
		// background.
		// ASVS v5.0.0-15.4.3 (L3 / PARTIAL): this blocks with the lock held if an earlier cancel hasn't been read yet,
		// and the goroutine that reads it needs the same lock.
		s.cancel <- true
	}

	// ASVS v5.0.0-7.4.1 (L1 / FULL): whoever still has a reference to the session sees that it has expired.
	// ASVS v5.0.0-14.2.7 (L3 / NONE): the session key and the ticket stay in memory until they are garbage collected.
	s.endTime = time.Now().UTC()
	s.renewTill = s.endTime
	s.sessionKeyExpiration = s.endTime
}

func (s *session) valid() bool {
	s.mux.RLock()
	defer s.mux.RUnlock()

	t := time.Now().UTC()
	// ASVS v5.0.0-9.2.1 (L1 / FULL): after a refresh has failed, the ticket is only used until it expires.
	if t.Before(s.endTime) && s.authTime.Before(t) {
		return true
	}

	return false
}

func (s *session) tgtPath() (realm string, tgt messages.Ticket, sessionKey types.EncryptionKey, okAsDelegate bool) {
	s.mux.RLock()
	defer s.mux.RUnlock()

	return s.realm, s.tgt, s.sessionKey, s.okAsDelegate
}

func (s *session) timeDetails() (string, time.Time, time.Time, time.Time, time.Time) {
	s.mux.RLock()
	defer s.mux.RUnlock()

	return s.realm, s.authTime, s.endTime, s.renewTill, s.sessionKeyExpiration
}

func (s *session) forwardable() bool {
	s.mux.RLock()
	defer s.mux.RUnlock()

	return types.IsFlagSet(&s.flags, flags.Forwardable)
}

func (s *session) addressed() bool {
	s.mux.RLock()
	defer s.mux.RUnlock()

	return len(s.addresses) > 0
}

func (s *session) supported() types.SupportedETypes {
	s.mux.RLock()
	defer s.mux.RUnlock()

	return s.supportedETypes
}

// JSON return information about the held sessions in a JSON format.
func (s *sessions) JSON() (string, error) {
	s.mux.RLock()
	defer s.mux.RUnlock()

	keys := slices.Sorted(maps.Keys(s.Entries))

	js := make([]jsonSession, len(keys))

	for i, k := range keys {
		r, at, et, rt, kt := s.Entries[k].timeDetails()
		j := jsonSession{
			Realm:                r,
			AuthTime:             at,
			EndTime:              et,
			RenewTill:            rt,
			SessionKeyExpiration: kt,
		}

		js[i] = j
	}

	b, err := json.MarshalIndent(js, "", "  ")
	if err != nil {
		return "", err
	}

	return string(b), nil
}

// ASVS v5.0.0-7.3.1 (L2 / NONE): a session is renewed, or started again with a new login, for as long as the client
// exists, whether it is used or not. Use Destroy to end it.
func (cl *Client) enableAutoSessionRenewal(s *session) {
	var timer *time.Timer

	s.mux.Lock()
	s.cancel = make(chan bool, 1)
	s.mux.Unlock()

	go func(s *session) {
		for {
			s.mux.RLock()
			// RFC4120 §2.3 (INFO / FULL): a ticket is renewed before it expires, when a sixth of its lifetime is left.
			w := (s.endTime.Sub(time.Now().UTC()) * 5) / 6
			s.mux.RUnlock()

			if w < 0 {
				return
			}

			timer = time.NewTimer(w)
			select {
			case <-timer.C:
				renewal, err := cl.refreshSession(s)
				if err != nil {
					cl.Log("error refreshing session: %v", err)
				}

				if !renewal && err == nil {
					// end this goroutine as there will have been a new login and new auto renewal goroutine created.
					return
				}
			case <-s.cancel:
				// cancel has been called. Stop the timer and exit.
				timer.Stop()
				return
			}
		}
	}(s)
}

func (cl *Client) renewTGT(s *session) error {
	realm, tgt, skey, okAsDelegate := s.tgtPath()

	// A ticket is renewed for the service it names, which can have another name for the realm than the client.
	spn := types.PrincipalName{
		NameType:   nametype.KRB_NT_SRV_INST,
		NameString: slices.Clone(tgt.SName.NameString),
	}

	// RFC4120 §2.3 (INFO / PARTIAL): the renewal is always asked of the KDC of the client, which cannot renew a ticket
	// that another realm issued after a referral.
	_, tgsRep, _, err := cl.requestTicket(spn, cl.principal().realm, tgt, skey, true, okAsDelegate)
	if err != nil {
		return krberror.Errorf(err, krberror.KRBMsgError, "error renewing TGT for %s", realm)
	}

	// ASVS v5.0.0-7.4.1 (L1 / PARTIAL): a renewal that is under way when the client is destroyed puts its session back
	// with a new ticket.
	s.update(tgsRep.Ticket, tgsRep.DecryptedEncPart)
	cl.sessions.update(s)
	cl.Log("TGT session renewed for %s (EndTime: %v)", realm, tgsRep.DecryptedEncPart.EndTime)

	return nil
}

func (cl *Client) refreshSession(s *session) (bool, error) {
	s.mux.RLock()
	realm, endTime, renewTill := s.realm, s.endTime, s.renewTill
	s.mux.RUnlock()
	cl.Log("refreshing TGT session for %s", realm)

	// RFC4120 §3.3 (INFO / FULL): a renewable ticket is only renewed before it has expired. After that the client logs
	// in again.
	if now := time.Now().UTC(); now.Before(endTime) && now.Before(renewTill) {
		err := cl.renewTGT(s)
		return true, err
	}

	err := cl.realmLogin(realm)

	return false, err
}

func (cl *Client) ensureValidSession(realm string) error {
	s, ok := cl.sessions.get(realm)
	if !ok {
		return cl.realmLogin(realm)
	}

	if !s.refreshDue() {
		return nil
	}

	if _, err := cl.refreshSession(s); err != nil {
		if !s.valid() {
			return err
		}

		cl.Log("error refreshing TGT session for %s, continuing with the current TGT: %v", realm, err)
	}

	return nil
}

func (s *session) refreshDue() bool {
	s.mux.RLock()
	defer s.mux.RUnlock()

	start := s.startTime
	if start.IsZero() {
		start = s.authTime
	}

	return s.endTime.Sub(time.Now().UTC()) <= s.endTime.Sub(start)/6
}

func (cl *Client) sessionTGT(realm string) (tgt messages.Ticket, sessionKey types.EncryptionKey, err error) {
	tgt, sessionKey, _, err = cl.sessionTGTPath(realm)

	return tgt, sessionKey, err
}

func (cl *Client) sessionTGTPath(realm string) (tgt messages.Ticket, sessionKey types.EncryptionKey, okAsDelegate bool, err error) {
	if err = cl.ensureValidSession(realm); err != nil {
		return tgt, sessionKey, false, err
	}

	s, ok := cl.sessions.get(realm)
	if !ok {
		return tgt, sessionKey, false, fmt.Errorf("could not find TGT session for %s", realm)
	}

	_, tgt, sessionKey, okAsDelegate = s.tgtPath()

	return tgt, sessionKey, okAsDelegate, nil
}

func (cl *Client) sessionTimes(realm string) (authTime, endTime time.Time, err error) {
	s, ok := cl.sessions.get(realm)
	if !ok {
		return authTime, endTime, fmt.Errorf("could not find TGT session for %s", realm)
	}

	_, authTime, endTime, _, _ = s.timeDetails()

	return authTime, endTime, nil
}

func (cl *Client) spnRealm(spn types.PrincipalName) string {
	return cl.Config.ResolveRealm(spn.NameString[len(spn.NameString)-1])
}
