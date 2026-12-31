// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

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

type authenticatorClock struct {
	now func() time.Time
	// ASVS v5.0.0-15.4.1 (L3 / FULL): all goroutines share the clock, and it is only read and changed while this lock
	// is held.
	mux  sync.Mutex
	last int64
}

// ASVS v5.0.0-15.4.2 (L3 / FULL): the time is read, compared and recorded in one step, so that no two authenticators
// get the same one.
func (c *authenticatorClock) next() time.Time {
	c.mux.Lock()
	defer c.mux.Unlock()

	// Read while holding the lock, as a time read before waiting for it could be so old by the time it is used that it
	// would be taken for the clock having been set back.
	t := c.now().UnixMicro()

	// RFC4120 §3.2.3 (SHOULD / FULL): the microseconds are incremented when the clock returns the same time again. This
	// works within one process.
	if t <= c.last && c.last-t < maxAuthenticatorTimeLead.Microseconds() {
		t = c.last + 1
	}

	c.last = t

	return time.UnixMicro(t).UTC()
}

// NewAuthenticator creates a new Authenticator. Its time is the current time, moved on by as many microseconds as it
// takes not to be that of another Authenticator created by this process.
func NewAuthenticator(realm string, cname PrincipalName) (Authenticator, error) {
	// RFC4120 §3.2.2 (SHOULD / FULL): the initial sequence number is random.
	seq, err := rand.Int(rand.Reader, big.NewInt(math.MaxUint32))
	if err != nil {
		return Authenticator{}, err
	}

	t := authenticatorTimes.next()

	return Authenticator{
		AVNO:   iana.PVNO,
		CRealm: realm,
		CName:  cname,
		Cksum:  Checksum{},
		Cusec:  t.Nanosecond() / int(time.Microsecond),
		CTime:  t,
		// ASVS v5.0.0-11.5.1 (L2 / PARTIAL): the number is from crypto/rand, but has 30 bits, as the field of RFC 4120
		// has 32. The keys protect the messages, and not this number.
		// RFC4120 §5.5.1 (SHOULD / PARTIAL): the initial sequence number is random, but only over 30 of the 32 bits.
		SeqNumber: seq.Int64() & 0x3fffffff,
	}, nil
}

// GenerateSeqNumberAndSubKey sets the Authenticator's sequence number and subkey.
func (a *Authenticator) GenerateSeqNumberAndSubKey(keyType int32, keySize int) (err error) {
	var seq *big.Int

	if seq, err = rand.Int(rand.Reader, big.NewInt(math.MaxUint32)); err != nil {
		return err
	}

	// RFC4120 §5.5.1 (SHOULD / PARTIAL): the initial sequence number is random, but only over 30 of the 32 bits.
	a.SeqNumber = seq.Int64() & 0x3fffffff
	// Generate subkey value.
	sk := make([]byte, keySize)

	// ASVS v5.0.0-11.5.1 (L2 / FULL): the subkey is from crypto/rand, with the full size of the key.
	// ASVS v5.0.0-11.6.1 (L2 / PARTIAL): a random value is all that the key of most encryption types needs. Those of
	// triple DES don't get their parity here, nor a check for weak keys.
	// RFC3961 §3 (MUST / PARTIAL): keys have to be generated in the format of the encryption type. The random octets
	// are taken as the key without random-to-key, which only makes a difference for triple DES.
	// RFC3961 §6.2 (MUST / NONE): a triple DES key generated here is not checked for weak keys.
	// RFC3961 §6.3 (INFO / NONE): a triple DES key generated here does not have the parity bits.
	// RFC4120 §3.2.6 (INFO / PARTIAL): a subkey should also have entropy from the session key. It is only made from
	// random numbers.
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
//
// ASVS v5.0.0-1.5.2 (L2 / FULL): the data is only decoded to this fixed type.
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
