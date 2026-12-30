// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/config"
	"github.com/go-krb5/krb5/credentials"
	"github.com/go-krb5/krb5/iana"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/iana/flags"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
)

// RFC 5896 Section 5.
func TestOKAsDelegateShouldRequireEveryCrossRealmTicketToHaveTheFlag(t *testing.T) {
	t.Parallel()

	const (
		unplaced = "HTTP/host.unplaced.example"
		placed   = "HTTP/host.other.example"
	)

	testCases := []struct {
		name     string
		spn      string
		have     []delegationHop
		service  bool
		expected bool
	}{
		{name: "HomeRealm", spn: unplaced, service: true, expected: true},
		{name: "HomeRealmWithoutTheFlag", spn: unplaced},
		{name: "Referral", spn: unplaced, have: []delegationHop{{"HUB.EXAMPLE", true}}, service: true, expected: true},
		{name: "ReferralWithoutTheFlag", spn: unplaced, have: []delegationHop{{"HUB.EXAMPLE", false}}, service: true},
		{name: "ReferralToAServiceWithoutTheFlag", spn: unplaced, have: []delegationHop{{"HUB.EXAMPLE", true}}},
		{name: "TwoReferrals", spn: unplaced, have: []delegationHop{{"HUB.EXAMPLE", true}, {"OTHER.EXAMPLE", true}}, service: true, expected: true},
		{name: "TwoReferralsFirstWithoutTheFlag", spn: unplaced, have: []delegationHop{{"HUB.EXAMPLE", false}, {"OTHER.EXAMPLE", true}}, service: true},
		{name: "TwoReferralsSecondWithoutTheFlag", spn: unplaced, have: []delegationHop{{"HUB.EXAMPLE", true}, {"OTHER.EXAMPLE", false}}, service: true},
		{name: "KnownRealm", spn: placed, have: []delegationHop{{"OTHER.EXAMPLE", true}}, service: true, expected: true},
		{name: "KnownRealmWithoutTheFlag", spn: placed, have: []delegationHop{{"OTHER.EXAMPLE", false}}, service: true},
		{name: "KnownRealmThroughAnother", spn: placed, have: []delegationHop{{"HUB.EXAMPLE", true}, {"OTHER.EXAMPLE", true}}, service: true, expected: true},
		{name: "KnownRealmThroughAnotherWithoutTheFlag", spn: placed, have: []delegationHop{{"HUB.EXAMPLE", false}, {"OTHER.EXAMPLE", true}}, service: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cl := delegationClient(t, tc.have, tc.service)

			_, _, err := cl.GetServiceTicket(tc.spn)
			require.NoError(t, err)
			assert.Equal(t, tc.expected, cl.OKAsDelegate(types.NewServicePrincipalName(tc.spn)))

			// The tickets for the other realms are used again for another service.
			second := "LDAP" + tc.spn[len("HTTP"):]

			_, _, err = cl.GetServiceTicket(second)
			require.NoError(t, err)
			assert.Equal(t, tc.expected, cl.OKAsDelegate(types.NewServicePrincipalName(second)))
		})
	}
}

func TestOKAsDelegateShouldKeepThePathOfARenewedTicket(t *testing.T) {
	t.Parallel()

	const spn = "HTTP/host.unplaced.example"

	for _, ok := range []bool{true, false} {
		cl := delegationClient(t, []delegationHop{{"HUB.EXAMPLE", ok}}, true)

		_, _, err := cl.GetServiceTicket(spn)
		require.NoError(t, err)

		e, found := cl.cache.getEntry(spn)
		require.True(t, found)

		_, err = cl.renewTicket(e)
		require.NoError(t, err)
		assert.Equal(t, ok, cl.OKAsDelegate(types.NewServicePrincipalName(spn)))
	}
}

func TestTGSExchangeShouldKnowTheTicketsForOtherRealmsInTheCache(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		realm    string
		have     bool
		path     bool
		expected bool
	}{
		{name: "HomeRealm", realm: s4uRealm, path: true, expected: true},
		{name: "OtherRealm", realm: "OTHER.EXAMPLE", have: true, path: true, expected: true},
		{name: "OtherRealmWithoutTheFlag", realm: "OTHER.EXAMPLE", path: true},
		{name: "OtherRealmThroughOneWithoutTheFlag", realm: "OTHER.EXAMPLE", have: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			const spn = "HTTP/host.unplaced.example"

			cl := delegationClient(t, []delegationHop{{"OTHER.EXAMPLE", true}}, true)
			key := s4uSessionKey()

			s, ok := cl.sessions.get(s4uRealm)
			require.True(t, ok)

			_, tgt, _, _ := s.tgtPath()

			if tc.realm != s4uRealm {
				_, rep, err := cl.TGSREQGenerateAndExchange(krbtgt(tc.realm), s4uRealm, tgt, key, false)
				require.NoError(t, err)

				tgt, key = rep.Ticket, rep.DecryptedEncPart.Key
			}

			cl.sessions.destroy()

			now := time.Now().UTC()
			cl.cache.addEntry(tgt, now, now, now.Add(time.Hour), now, key, 0, okAsDelegateFlags(tc.have), tc.path)

			_, _, err := cl.TGSREQGenerateAndExchange(types.NewServicePrincipalName(spn), "OTHER.EXAMPLE", tgt, key, false)
			require.NoError(t, err)
			assert.Equal(t, tc.expected, cl.OKAsDelegate(types.NewServicePrincipalName(spn)))
		})
	}
}

func TestOKAsDelegatePathShouldVisitEachRealmOnce(t *testing.T) {
	t.Parallel()

	const (
		realms = 40
		copies = 10
	)

	issued := make(map[string][]crossRealmTicket)

	for i := range realms {
		for range copies {
			issued[strconv.Itoa(i+1)] = append(issued[strconv.Itoa(i+1)], crossRealmTicket{issuer: strconv.Itoa(i), okAsDelegate: true})
		}
	}

	done := make(chan bool, 1)

	go func() { done <- okAsDelegatePath(issued, map[string]bool{"0": true}, strconv.Itoa(realms)) }()

	select {
	case actual := <-done:
		assert.True(t, actual)
	case <-time.After(10 * time.Second):
		t.Fatal("the paths are followed more than once")
	}
}

func TestOKAsDelegateTicketShouldOnlyAnswerForTheCachedTicket(t *testing.T) {
	t.Parallel()

	const spn = "HTTP/host.unplaced.example"

	cl := delegationClient(t, nil, true)

	tkt, _, err := cl.GetServiceTicket(spn)
	require.NoError(t, err)
	assert.True(t, cl.OKAsDelegateTicket(tkt))

	other := tkt
	other.EncPart.Cipher = []byte("another ticket")
	assert.False(t, cl.OKAsDelegateTicket(other))

	other = tkt
	other.Realm = "OTHER.EXAMPLE"
	assert.False(t, cl.OKAsDelegateTicket(other))
}

func TestTGSExchangeShouldNotTrustATicketTheClientDoesNotHold(t *testing.T) {
	t.Parallel()

	const spn = "HTTP/host.unplaced.example"

	cl := delegationClient(t, nil, true)

	s, ok := cl.sessions.get(s4uRealm)
	require.True(t, ok)

	_, tgt, key, _ := s.tgtPath()

	_, _, err := cl.TGSREQGenerateAndExchange(types.NewServicePrincipalName(spn), s4uRealm, tgt, key, false)
	require.NoError(t, err)
	assert.True(t, cl.OKAsDelegate(types.NewServicePrincipalName(spn)))

	tgt.EncPart.Cipher = []byte("another ticket")

	_, _, err = cl.TGSREQGenerateAndExchange(types.NewServicePrincipalName(spn), s4uRealm, tgt, key, false)
	require.NoError(t, err)
	assert.False(t, cl.OKAsDelegate(types.NewServicePrincipalName(spn)))
}

func TestOKAsDelegateShouldExamineTheTicketsOfACredentialsCache(t *testing.T) {
	t.Parallel()

	const spn = "HTTP/host.other.example"

	testCases := []struct {
		name     string
		realm    string
		have     []delegationTicket
		expected bool
	}{
		{name: "HomeRealm", realm: s4uRealm, expected: true},
		{name: "WithoutTheCrossRealmTicket", realm: "OTHER.EXAMPLE"},
		{name: "CrossRealmTicket", realm: "OTHER.EXAMPLE", have: []delegationTicket{{s4uRealm, "OTHER.EXAMPLE", true}}, expected: true},
		{name: "CrossRealmTicketWithoutTheFlag", realm: "OTHER.EXAMPLE", have: []delegationTicket{{s4uRealm, "OTHER.EXAMPLE", false}}},
		{name: "Chain", realm: "OTHER.EXAMPLE", have: []delegationTicket{{"HUB.EXAMPLE", "OTHER.EXAMPLE", true}, {s4uRealm, "HUB.EXAMPLE", true}}, expected: true},
		{name: "ChainWithoutTheFlag", realm: "OTHER.EXAMPLE", have: []delegationTicket{{"HUB.EXAMPLE", "OTHER.EXAMPLE", true}, {s4uRealm, "HUB.EXAMPLE", false}}},
		{name: "TwoPathsOneWithoutTheFlag", realm: "OTHER.EXAMPLE", have: []delegationTicket{{s4uRealm, "OTHER.EXAMPLE", true}, {"HUB.EXAMPLE", "OTHER.EXAMPLE", true}}},
		{name: "Loop", realm: "OTHER.EXAMPLE", have: []delegationTicket{{"HUB.EXAMPLE", "OTHER.EXAMPLE", true}, {"OTHER.EXAMPLE", "HUB.EXAMPLE", true}}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cc := credentials.NewV4CCache()
			cc.SetDefaultPrincipal(credentials.NewPrincipal(alice(), s4uRealm))

			add := func(realm string, sname types.PrincipalName, ok bool) {
				tkt := messages.Ticket{
					TktVNO: iana.PVNO, Realm: realm, SName: sname,
					EncPart: types.EncryptedData{EType: etypeID.AES256_CTS_HMAC_SHA1_96, KVNO: 1, Cipher: []byte(realm)},
				}
				b, err := tkt.Marshal()
				require.NoError(t, err)

				now := time.Now().UTC()

				cc.AddCredential(&credentials.Credential{
					Client: credentials.NewPrincipal(alice(), s4uRealm), Server: credentials.NewPrincipal(sname, realm),
					Key: s4uSessionKey(), AuthTime: now, StartTime: now, EndTime: now.Add(time.Hour), RenewTill: now,
					TicketFlags: okAsDelegateFlags(ok), Ticket: b,
				})
			}

			add(s4uRealm, krbtgt(s4uRealm), false)

			for _, x := range tc.have {
				add(x.issuer, krbtgt(x.realm), x.ok)
			}

			add(tc.realm, types.NewServicePrincipalName(spn), true)

			cl, err := NewFromCCache(cc, config.New())
			require.NoError(t, err)
			assert.Equal(t, tc.expected, cl.OKAsDelegate(types.NewServicePrincipalName(spn)))
		})
	}
}

func TestSessionShouldNotAllowDelegationAfterARenewalWithoutTheFlag(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name       string
		crossRealm bool
		have       bool
		renewed    bool
		expected   bool
	}{
		{name: "HomeRealm", have: true, expected: true},
		{name: "CrossRealm", crossRealm: true, have: true, renewed: true, expected: true},
		{name: "CrossRealmWithoutTheFlag", crossRealm: true, have: true},
		{name: "CrossRealmThatWasNotAllowed", crossRealm: true, renewed: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			s := &session{crossRealm: tc.crossRealm, okAsDelegate: tc.have}
			s.update(messages.Ticket{}, messages.EncKDCRepPart{Flags: okAsDelegateFlags(tc.renewed)})
			assert.Equal(t, tc.expected, s.okAsDelegate)
		})
	}
}

type delegationHop struct {
	realm string
	ok    bool
}

type delegationTicket struct {
	issuer string
	realm  string
	ok     bool
}

func delegationClient(t *testing.T, path []delegationHop, service bool) *Client {
	t.Helper()

	kdc := newS4UKDC(t, delegationAnswer(t, path, service))

	cl := s4uClient(t, kdc.addr)
	t.Cleanup(cl.Destroy)

	for _, realm := range []string{"HUB.EXAMPLE", "OTHER.EXAMPLE"} {
		cl.Config.Realms = append(cl.Config.Realms, config.Realm{Realm: realm, KDC: []string{kdc.addr}})
	}

	return cl
}

func delegationAnswer(t *testing.T, path []delegationHop, service bool) func(n int, req messages.TGSReq) []byte {
	t.Helper()

	return func(_ int, req messages.TGSReq) []byte {
		next := 0

		for i, h := range path {
			if h.realm == req.ReqBody.Realm {
				next = i + 1
			}
		}

		sname, ok := req.ReqBody.SName, service
		if next < len(path) {
			sname, ok = krbtgt(path[next].realm), path[next].ok
		}

		return marshalTGSRep(t, tgsRepFlagged(t, req, referredSessionKey(t, req), types.NewPrincipalName(nametype.KRB_NT_SRV_HST, s4uService), sname, okAsDelegateFlags(ok)))
	}
}

func krbtgt(realm string) types.PrincipalName {
	return types.PrincipalName{NameType: nametype.KRB_NT_SRV_INST, NameString: []string{s4uKrbtgt, realm}}
}

func okAsDelegateFlags(ok bool) asn1.BitString {
	f := types.NewKrbFlags()
	if ok {
		types.SetFlag(&f, flags.OKAsDelegate)
	}

	return f
}
