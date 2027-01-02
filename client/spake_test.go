// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/iana/errorcode"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/iana/patype"
	"github.com/go-krb5/krb5/internal/spake/spaketest"
	"github.com/go-krb5/krb5/keytab"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
)

// RFC 9588 Sections 3.2, 4.1 to 4.6 and 7.
func TestSPAKELogin(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		have     spakeKDC
		keytab   bool
		expected []string
	}{
		{name: "FullProtocol", expected: []string{noSPAKE, spakeSupport, spakeResponse, spakeSupport, spakeResponse}},
		{name: "OptimisticChallenge", have: spakeKDC{optimistic: true}, expected: []string{noSPAKE, spakeResponse, spakeSupport, spakeResponse}},
		{name: "OptimisticChallengeForAnotherGroup", have: spakeKDC{optimistic: true, optimisticGroup: 2}, expected: []string{noSPAKE, spakeSupport, spakeResponse, spakeSupport, spakeResponse}},
		{name: "IgnoredGuess", have: spakeKDC{ignoreGuess: true}, expected: []string{noSPAKE, spakeSupport, spakeResponse, spakeSupport, spakeSupport, spakeResponse}},
		{name: "IgnoredGuessAndOptimisticChallenge", have: spakeKDC{ignoreGuess: true, optimistic: true}, expected: []string{noSPAKE, spakeResponse, spakeSupport, spakeResponse}},
		{name: "ExpiredConversation", have: spakeKDC{expire: true}, expected: []string{noSPAKE, spakeSupport, spakeResponse, noSPAKE, spakeSupport, spakeResponse, spakeSupport, spakeResponse}},
		{name: "Keytab", keytab: true, expected: []string{noSPAKE, spakeSupport, spakeResponse, spakeSupport, spakeResponse}},
	}

	for _, tc := range testCases {
		for _, fast := range []bool{false, true} {
			name := tc.name
			if fast {
				name += "InsideOfFAST"
			}

			t.Run(name, func(t *testing.T) {
				t.Parallel()

				k := tc.have
				k.fast, k.key = fast, saltedKey(t)
				cl := k.start(t)

				if tc.keytab {
					k.key = defaultSaltKey(t, cl)

					kt := keytab.New()
					require.NoError(t, kt.AddEntry(asUser, asRealm, asPass, time.Now(), 1, etypeID.AES256_CTS_HMAC_SHA1_96))

					armor := cl.settings.armor
					cl = NewWithKeytab(asUser, asRealm, kt, cl.Config, FASTArmor(armor))
					t.Cleanup(cl.Destroy)
				}

				require.NoError(t, cl.Login())
				require.NoError(t, cl.Login())
				assert.Equal(t, tc.expected, k.seen(t))
			})
		}
	}
}

// RFC 9588 Sections 4.2, 4.6 and 10.5.
func TestSPAKELoginWithoutSPAKE(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		have     spakeKDC
		groups   []string
		disabled bool
		assume   bool
		expected []string
		err      error
	}{
		{name: "NotOffered", have: spakeKDC{absent: true}, expected: []string{noSPAKE, timestamp}},
		{name: "NotOfferedAndTimestampDisabled", have: spakeKDC{absent: true}, disabled: true, expected: []string{noSPAKE}, err: ErrEncryptedTimestampDisabled},
		{name: "TurnedOff", groups: []string{}, expected: []string{noSPAKE, timestamp}},
		{name: "TurnedOffAndTimestampDisabled", groups: []string{}, disabled: true, assume: true, expected: []string{noSPAKE}, err: ErrEncryptedTimestampDisabled},
		{name: "OnlyUnknownGroups", groups: []string{"P-256"}, expected: []string{noSPAKE, timestamp}},
		{name: "GroupsRefused", have: spakeKDC{refuseGroups: true}, expected: []string{noSPAKE, spakeSupport, timestamp}},
		{name: "GroupsRefusedWithHints", have: spakeKDC{refuseGroups: true, hints: true}, expected: []string{noSPAKE, spakeSupport, timestamp}},
		{name: "GroupsRefusedAndTimestampDisabled", have: spakeKDC{refuseGroups: true}, disabled: true, expected: []string{noSPAKE, spakeSupport}, err: ErrEncryptedTimestampDisabled},
		{name: "AnotherGroup", have: spakeKDC{group: 2}, expected: []string{noSPAKE, spakeSupport, timestamp}},
		{name: "AnotherGroupAndTimestampDisabled", have: spakeKDC{group: 2}, disabled: true, expected: []string{noSPAKE, spakeSupport}, err: ErrEncryptedTimestampDisabled},
		{name: "GuessWithTimestampDisabled", disabled: true, assume: true, expected: []string{spakeSupport, spakeResponse}},
		{name: "GuessRefusedWithHints", have: spakeKDC{refuseGroups: true, hints: true}, disabled: true, assume: true, expected: []string{spakeSupport}, err: ErrEncryptedTimestampDisabled},
		{name: "GuessRefused", have: spakeKDC{refuseGroups: true}, disabled: true, assume: true, expected: []string{spakeSupport, noSPAKE}, err: ErrEncryptedTimestampDisabled},
		{name: "GuessOfTheTimestamp", assume: true, expected: []string{timestamp}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			k := tc.have
			k.key = saltedKey(t)
			cl := k.start(t)
			cl.Config.Realms[0].DisableEncryptedTimestamp = tc.disabled
			cl.settings.assumePreAuthentication.Store(tc.assume)

			if tc.assume {
				cl.settings.preAuthEType.Store(etypeID.AES256_CTS_HMAC_SHA1_96)
				cl.settings.preAuthPAData.store(cl.Credentials.CName(), asRealm, saltPAData(t, kdcSalt))
			}

			if tc.groups != nil {
				cl.Config.LibDefaults.SPAKEPreauthGroups = tc.groups
			}

			assert.ErrorIs(t, cl.Login(), tc.err)
			assert.Equal(t, tc.expected, k.seen(t))
		})
	}
}

// RFC 9588 Sections 4.3, 4.4 and 10.5.
func TestSPAKELoginErrors(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		have     spakeKDC
		expected []string
		err      string
	}{
		{name: "WrongPassword", have: spakeKDC{key: hostSessionKey(), hints: true}, expected: []string{noSPAKE, spakeSupport, spakeResponse}, err: "KDC_ERR_PREAUTH_FAILED"},
		{name: "SecondFactor", have: spakeKDC{factor: 2}, expected: []string{noSPAKE, spakeSupport}, err: "second factor"},
		{name: "AnotherRoundTrip", have: spakeKDC{more: true}, expected: []string{noSPAKE, spakeSupport, spakeResponse}, err: "KDC_ERR_MORE_PREAUTH_DATA_REQUIRED"},
		{name: "ReplyWithTheLongTermKey", have: spakeKDC{unstrengthened: true}, expected: []string{noSPAKE, spakeSupport, spakeResponse}, err: "integrity"},
		{name: "NoChallenge", have: spakeKDC{challenge: []byte{}}, expected: []string{noSPAKE, spakeSupport}, err: "KDC_ERR_MORE_PREAUTH_DATA_REQUIRED"},
		{name: "NotAChallenge", have: spakeKDC{challenge: spaketest.Support}, expected: []string{noSPAKE, spakeSupport}, err: "not a challenge"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			k := tc.have
			if k.key.KeyType == 0 {
				k.key = saltedKey(t)
			}

			assert.ErrorContains(t, k.start(t).Login(), tc.err)
			assert.Equal(t, tc.expected, k.seen(t))
		})
	}
}

// RFC 9588 Section 10.5.
func TestDisabledEncryptedTimestampIsKeptAfterAReferral(t *testing.T) {
	t.Parallel()

	other := newASKDC(t, func(int, messages.ASReq) []byte { return preAuthRequiredReply(t, kdcSalt) })

	kdc := newASKDC(t, func(int, messages.ASReq) []byte {
		e := messages.KRBError{}
		require.NoError(t, e.Unmarshal(krbErrorReply(t, errorcode.KDC_ERR_WRONG_REALM, nil)))

		e.CRealm = attackerRealm

		b, err := e.Marshal()
		require.NoError(t, err)

		return b
	})

	cl := asClient(t, kdc.addr)
	cl.Config.Realms[0].DisableEncryptedTimestamp = true
	cl.Config.Realms = append(cl.Config.Realms, cl.Config.Realms[0])
	cl.Config.Realms[1].Realm, cl.Config.Realms[1].KDC, cl.Config.Realms[1].DisableEncryptedTimestamp = attackerRealm, []string{other.addr}, false

	assert.ErrorIs(t, cl.Login(), ErrEncryptedTimestampDisabled)
	assert.Len(t, other.seen(), 1)
}

type spakeKDC struct {
	key  types.EncryptionKey
	fast bool

	absent, optimistic, ignoreGuess, expire, refuseGroups, hints, more, unstrengthened bool

	optimisticGroup, group, factor byte
	challenge                      []byte

	kdc      *asKDC
	exchange *spaketest.KDC
}

func (k *spakeKDC) start(t *testing.T) *Client {
	t.Helper()

	k.kdc = newASKDC(t, func(_ int, req messages.ASReq) []byte { return k.answer(t, req) })

	if k.fast {
		return fastClient(t, k.kdc.addr)
	}

	return asClient(t, k.kdc.addr)
}

func (k *spakeKDC) answer(t *testing.T, req messages.ASReq) []byte {
	t.Helper()

	pas := req.PAData
	refuse := func(code int32, pas types.PADataSequence) []byte { return krbErrorReply(t, code, pas) }
	accept := func(key types.EncryptionKey) []byte { return asRepWithKey(t, req, key, nil) }

	if k.fast {
		x := openFAST(t, req)
		pas = x.inner.PAData
		refuse = func(code int32, pas types.PADataSequence) []byte { return x.refuse(t, code, pas) }
		accept = func(key types.EncryptionKey) []byte {
			return x.grant(t, func(g *grant) { g.longTerm, g.challenge = key, "" })
		}
	}

	cookie := types.PAData{PADataType: patype.PA_FX_COOKIE, PADataValue: []byte("cookie")}
	value := paValue(pas, patype.PA_SPAKE)
	guess := !pas.Contains(patype.PA_FX_COOKIE)

	var hints types.PADataSequence
	if k.hints {
		hints = saltPAData(t, kdcSalt)
	}

	switch kind := spakeKind(pas); {
	case kind == timestamp:
		require.NoError(t, decryptEncTimestamp(t, req, k.key))

		return accept(k.key)
	case kind == noSPAKE, kind == spakeSupport && guess && k.ignoreGuess:
		offer := append(saltPAData(t, kdcSalt), cookie)

		if !k.absent {
			offer = append(offer, types.PAData{PADataType: patype.PA_SPAKE, PADataValue: k.offer(t)})
		}

		return refuse(errorcode.KDC_ERR_PREAUTH_REQUIRED, offer)
	case kind == spakeSupport && k.refuseGroups:
		return refuse(errorcode.KDC_ERR_PREAUTH_FAILED, hints)
	case kind == spakeSupport:
		assert.Equal(t, spaketest.Support, value)

		k.exchange = &spaketest.KDC{Key: k.key, Group: k.group, Factor: k.factor}

		challenge := k.exchange.Challenge(t, value)
		if k.challenge != nil {
			challenge = k.challenge
		}

		reply := types.PADataSequence{cookie, {PADataType: patype.PA_SPAKE, PADataValue: challenge}}

		// RFC 9588 Section 4.6.
		if guess {
			reply = append(reply, saltPAData(t, kdcSalt)...)
		}

		return refuse(errorcode.KDC_ERR_MORE_PREAUTH_DATA_REQUIRED, reply)
	default:
		return k.open(t, req, value, hints, refuse, accept)
	}
}

func (k *spakeKDC) offer(t *testing.T) []byte {
	t.Helper()

	if !k.optimistic {
		return nil
	}

	k.exchange = &spaketest.KDC{Key: k.key, Group: k.optimisticGroup}

	return k.exchange.Challenge(t, nil)
}

func (k *spakeKDC) open(t *testing.T, req messages.ASReq, value []byte, hints types.PADataSequence, refuse func(int32, types.PADataSequence) []byte, accept func(types.EncryptionKey) []byte) []byte {
	t.Helper()

	if k.expire {
		k.expire = false

		return refuse(errorcode.KDC_ERR_PREAUTH_EXPIRED, nil)
	}

	if k.more {
		return refuse(errorcode.KDC_ERR_MORE_PREAUTH_DATA_REQUIRED, types.PADataSequence{{PADataType: patype.PA_SPAKE, PADataValue: []byte{0xa3, 2, 0x30, 0}}})
	}

	body, err := req.ReqBody.Marshal()
	require.NoError(t, err)

	key, ok := k.exchange.Open(t, value, body)

	switch {
	case !ok:
		return refuse(errorcode.KDC_ERR_PREAUTH_FAILED, hints)
	case k.unstrengthened:
		return accept(k.key)
	default:
		return accept(key)
	}
}

func (k *spakeKDC) seen(t *testing.T) []string {
	t.Helper()

	reqs := k.kdc.seen()
	kinds := make([]string, 0, len(reqs))

	for _, req := range reqs {
		pas := req.PAData
		if k.fast {
			pas = openFAST(t, req).inner.PAData
		}

		kinds = append(kinds, spakeKind(pas))
	}

	return kinds
}

func spakeKind(pas types.PADataSequence) string {
	value := paValue(pas, patype.PA_SPAKE)

	switch {
	case pas.Contains(patype.PA_ENC_TIMESTAMP):
		return timestamp
	case len(value) == 0:
		return noSPAKE
	case value[0] == 0xa0:
		return spakeSupport
	default:
		return spakeResponse
	}
}
