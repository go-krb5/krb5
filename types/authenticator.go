// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package types provides Kerberos 5 data types.
package types

import (
	"crypto/rand"
	"fmt"
	"math"
	"math/big"
	"sync"
	"time"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/asn1tools"
	"github.com/go-krb5/krb5/iana"
	"github.com/go-krb5/krb5/iana/asn1apptag"
)

// Authenticator - A record containing information that can be shown to have been recently generated using the session
// key known only by the client and server.
// https://tools.ietf.org/html/rfc4120#section-5.5.1
type Authenticator struct {
	AVNO              int               `asn1:"explicit,tag:0"`
	CRealm            string            `asn1:"general,explicit,tag:1"`
	CName             PrincipalName     `asn1:"explicit,tag:2"`
	Cksum             Checksum          `asn1:"explicit,optional,tag:3"`
	Cusec             int               `asn1:"explicit,tag:4"`
	CTime             time.Time         `asn1:"generalized,explicit,tag:5"`
	SubKey            EncryptionKey     `asn1:"explicit,optional,tag:6"`
	SeqNumber         int64             `asn1:"explicit,optional,tag:7"`
	AuthorizationData AuthorizationData `asn1:"explicit,optional,tag:8"`
}

// maxAuthenticatorTimeLead is how far the last time issued may be ahead of the clock and still be counted on from. The
// clock being further behind than this means it was set back, and it is followed.
const maxAuthenticatorTimeLead = time.Second

// authenticatorClock issues the times of authenticators, none of them twice unless the clock is set back.
type authenticatorClock struct {
	now  func() time.Time
	mux  sync.Mutex
	last int64
}

// authenticatorTimes is shared by the whole process, as a server tells the authenticators of a client apart by time
// whichever goroutine or client.Client they came from.
var authenticatorTimes = authenticatorClock{now: time.Now}

// next returns the current time to the microsecond, or the microsecond after the last time issued when the current time
// is not later than that.
//
// RFC 4120 Section 3.2.3 has it that client implementations "SHOULD ensure that the timestamps are not reused, possibly
// by incrementing the microseconds field in the time stamp when the clock returns the same time for multiple requests",
// since a server refuses the second as a replay: https://www.rfc-editor.org/rfc/rfc4120#section-3.2.3
func (c *authenticatorClock) next() time.Time {
	c.mux.Lock()
	defer c.mux.Unlock()

	// Read while holding the lock, as a time read before waiting for it could be so old by the time it is used that it
	// would be taken for the clock having been set back.
	t := c.now().UnixMicro()

	if t <= c.last && c.last-t < maxAuthenticatorTimeLead.Microseconds() {
		t = c.last + 1
	}

	c.last = t

	return time.UnixMicro(t).UTC()
}

// NewAuthenticator creates a new Authenticator. Its time is the current time, moved on by as many microseconds as it
// takes not to be that of another Authenticator created by this process.
func NewAuthenticator(realm string, cname PrincipalName) (Authenticator, error) {
	seq, err := rand.Int(rand.Reader, big.NewInt(math.MaxUint32))
	if err != nil {
		return Authenticator{}, err
	}

	t := authenticatorTimes.next()

	return Authenticator{
		AVNO:      iana.PVNO,
		CRealm:    realm,
		CName:     cname,
		Cksum:     Checksum{},
		Cusec:     t.Nanosecond() / int(time.Microsecond),
		CTime:     t,
		SeqNumber: seq.Int64() & 0x3fffffff,
	}, nil
}

// GenerateSeqNumberAndSubKey sets the Authenticator's sequence number and subkey.
func (a *Authenticator) GenerateSeqNumberAndSubKey(keyType int32, keySize int) (err error) {
	var seq *big.Int

	if seq, err = rand.Int(rand.Reader, big.NewInt(math.MaxUint32)); err != nil {
		return err
	}

	a.SeqNumber = seq.Int64() & 0x3fffffff
	// Generate subkey value.
	sk := make([]byte, keySize)

	if _, err = rand.Read(sk); err != nil {
		return err
	}

	a.SubKey = EncryptionKey{
		KeyType:  keyType,
		KeyValue: sk,
	}

	return nil
}

// Unmarshal bytes into the Authenticator.
func (a *Authenticator) Unmarshal(b []byte) error {
	_, err := asn1.UnmarshalWithParams(b, a, fmt.Sprintf("application,explicit,tag:%v", asn1apptag.Authenticator))
	return err
}

// Marshal the Authenticator.
func (a *Authenticator) Marshal() ([]byte, error) {
	b, err := asn1tools.Marshal(*a)
	if err != nil {
		return nil, err
	}

	b = asn1tools.AddASNAppTag(b, asn1apptag.Authenticator)

	return b, nil
}
