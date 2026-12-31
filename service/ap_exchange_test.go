// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/asn1tools"
	"github.com/go-krb5/krb5/client"
	"github.com/go-krb5/krb5/config"
	"github.com/go-krb5/krb5/credentials"
	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/gssapi"
	"github.com/go-krb5/krb5/iana/adtype"
	"github.com/go-krb5/krb5/iana/asn1apptag"
	"github.com/go-krb5/krb5/iana/chksumtype"
	"github.com/go-krb5/krb5/iana/errorcode"
	"github.com/go-krb5/krb5/iana/flags"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/internal/fixture"
	"github.com/go-krb5/krb5/keytab"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
)

func TestVerifyAPREQ(t *testing.T) {
	t.Parallel()

	cl := getClient(t)
	sname := types.PrincipalName{
		NameType:   nametype.KRB_NT_PRINCIPAL,
		NameString: []string{"HTTP", "host.test.gokrb5"},
	}
	b, _ := hex.DecodeString(fixture.Read(t, "../test/fixtures/gokrb5/http.keytab.hex"))
	kt := keytab.New()
	require.NoError(t, kt.Unmarshal(b))

	st := time.Now().UTC()

	tkt, sessionKey, err := messages.NewTicket(cl.Credentials.CName(), cl.Credentials.Domain(),
		sname, "TEST.GOKRB5",
		types.NewKrbFlags(),
		kt,
		18,
		1,
		st,
		st,
		st.Add(time.Duration(24)*time.Hour),
		st.Add(time.Duration(48)*time.Hour),
	)

	require.NoError(t, err)

	APReq, err := messages.NewAPReq(
		tkt,
		sessionKey,
		newTestAuthenticator(t, *cl.Credentials),
	)

	require.NoError(t, err)

	h, _ := types.GetHostAddress("127.0.0.1:1234")
	s := NewSettings(kt, ClientAddress(h))

	ok, creds, err := VerifyAPREQ(&APReq, s)
	assert.True(t, ok)
	assert.NoError(t, err)

	require.NotNil(t, creds)
	assert.Equal(t, "TEST.GOKRB5", creds.Domain())
	assert.Equal(t, cl.Credentials.CName(), creds.CName())
}

func TestVerifyAPREQShouldRefuse(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name         string
		ticketFlags  []int
		ticketStart  time.Duration
		ticketEnd    time.Duration
		cname        string
		crealm       string
		clockOffset  time.Duration
		settings     []func(*Settings)
		expected     string
		expectedCode int32
	}{
		{
			name:      "PrincipalOverrideWithoutAKey",
			ticketEnd: 24 * time.Hour,
			cname:     "testuser1",
			crealm:    "TEST.GOKRB5",
			settings:  []func(*Settings){KeytabPrincipal("foo")},
			expected:  "[Root cause: Decrypting_Error] Decrypting_Error: error decrypting encpart of service ticket provided: KRB Error: (45) KRB_AP_ERR_NOKEY Service key not available - Could not get key from keytab: matching key not found in keytab. Looking for \"foo\" realm: TEST.GOKRB5 kvno: 1 etype: 18",
		},
		{
			name:         "AuthenticatorWithAnotherCName",
			ticketEnd:    24 * time.Hour,
			cname:        "BADMATCH",
			crealm:       "TEST.GOKRB5",
			expected:     "KRB Error: (36) KRB_AP_ERR_BADMATCH Ticket and authenticator don't match - CName in Authenticator does not match that in service ticket",
			expectedCode: errorcode.KRB_AP_ERR_BADMATCH,
		},
		{
			// A client cannot claim an arbitrary realm by placing it in the authenticator, which it seals itself, while
			// presenting a ticket issued to it in its own realm. See RFC 4120 section 3.2.3 and
			// https://github.com/jcmturner/gokrb5/issues/577.
			name:         "AuthenticatorWithAnotherCRealm",
			ticketEnd:    24 * time.Hour,
			cname:        "testuser1",
			crealm:       "ELEVATED.GOKRB5",
			expected:     "KRB Error: (36) KRB_AP_ERR_BADMATCH Ticket and authenticator don't match - CRealm in Authenticator does not match that in service ticket",
			expectedCode: errorcode.KRB_AP_ERR_BADMATCH,
		},
		{
			name:         "LargeClockSkew",
			ticketEnd:    24 * time.Hour,
			cname:        "testuser1",
			crealm:       "TEST.GOKRB5",
			clockOffset:  -10 * time.Minute,
			expected:     "KRB Error: (37) KRB_AP_ERR_SKEW Clock skew too great - clock skew with client too large. greater than 5m0s seconds",
			expectedCode: errorcode.KRB_AP_ERR_SKEW,
		},
		{
			name:         "FutureTicket",
			ticketStart:  60 * time.Minute,
			ticketEnd:    24 * time.Hour,
			cname:        "testuser1",
			crealm:       "TEST.GOKRB5",
			expected:     "KRB Error: (33) KRB_AP_ERR_TKT_NYV Ticket not yet valid - service ticket provided is not yet valid",
			expectedCode: errorcode.KRB_AP_ERR_TKT_NYV,
		},
		{
			name:         "InvalidTicket",
			ticketFlags:  []int{flags.Invalid},
			ticketEnd:    24 * time.Hour,
			cname:        "testuser1",
			crealm:       "TEST.GOKRB5",
			expected:     "KRB Error: (33) KRB_AP_ERR_TKT_NYV Ticket not yet valid - service ticket provided is not yet valid",
			expectedCode: errorcode.KRB_AP_ERR_TKT_NYV,
		},
		{
			name:         "ExpiredTicket",
			ticketEnd:    -30 * time.Minute,
			cname:        "testuser1",
			crealm:       "TEST.GOKRB5",
			expected:     "KRB Error: (32) KRB_AP_ERR_TKT_EXPIRED Ticket expired - service ticket provided has expired",
			expectedCode: errorcode.KRB_AP_ERR_TKT_EXPIRED,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cl := getClient(t)
			sname := types.PrincipalName{
				NameType:   nametype.KRB_NT_PRINCIPAL,
				NameString: []string{"HTTP", "host.test.gokrb5"},
			}

			b, err := hex.DecodeString(fixture.Read(t, "../test/fixtures/gokrb5/http.keytab.hex"))
			require.NoError(t, err)

			kt := keytab.New()
			require.NoError(t, kt.Unmarshal(b))

			st := time.Now().UTC()

			f := types.NewKrbFlags()
			for _, flag := range tc.ticketFlags {
				types.SetFlag(&f, flag)
			}

			tkt, sessionKey, err := messages.NewTicket(cl.Credentials.CName(), cl.Credentials.Domain(),
				sname, "TEST.GOKRB5",
				f,
				kt,
				18,
				1,
				st,
				st.Add(tc.ticketStart),
				st.Add(tc.ticketEnd),
				st.Add(48*time.Hour),
			)
			require.NoError(t, err)

			a := newTestAuthenticator(t, *cl.Credentials)
			a.CName = types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, tc.cname)
			a.CRealm = tc.crealm
			a.CTime = a.CTime.Add(tc.clockOffset)

			apReq, err := messages.NewAPReq(tkt, sessionKey, a)
			require.NoError(t, err)

			h, err := types.GetHostAddress("127.0.0.1:1234")
			require.NoError(t, err)

			ok, _, err := VerifyAPREQ(&apReq, NewSettings(kt, append([]func(*Settings){ClientAddress(h)}, tc.settings...)...))
			require.False(t, ok)
			require.EqualError(t, err, tc.expected)

			if tc.expectedCode != 0 {
				require.IsType(t, messages.KRBError{}, err)
				assert.Equal(t, tc.expectedCode, err.(messages.KRBError).ErrorCode)
			}
		})
	}
}

func TestVerifyAPREQReplay(t *testing.T) {
	cl := getClient(t)
	sname := types.PrincipalName{
		NameType:   nametype.KRB_NT_PRINCIPAL,
		NameString: []string{"HTTP", "host.test.gokrb5"},
	}
	b, _ := hex.DecodeString(fixture.Read(t, "../test/fixtures/gokrb5/http.keytab.hex"))
	kt := keytab.New()
	require.NoError(t, kt.Unmarshal(b))

	st := time.Now().UTC()

	tkt, sessionKey, err := messages.NewTicket(cl.Credentials.CName(), cl.Credentials.Domain(),
		sname, "TEST.GOKRB5",
		types.NewKrbFlags(),
		kt,
		18,
		1,
		st,
		st,
		st.Add(time.Duration(24)*time.Hour),
		st.Add(time.Duration(48)*time.Hour),
	)
	require.NoError(t, err)

	APReq, err := messages.NewAPReq(
		tkt,
		sessionKey,
		newTestAuthenticator(t, *cl.Credentials),
	)
	require.NoError(t, err)

	h, _ := types.GetHostAddress("127.0.0.1:1234")
	s := NewSettings(kt, ClientAddress(h))

	ok, _, err := VerifyAPREQ(&APReq, s)
	require.NoError(t, err)
	assert.True(t, ok)

	ok, _, err = VerifyAPREQ(&APReq, s)
	require.False(t, ok)
	require.EqualError(t, err, "KRB Error: (34) KRB_AP_ERR_REPEAT Request is a replay - replay detected")

	assert.IsType(t, messages.KRBError{}, err)
	assert.Equal(t, errorcode.KRB_AP_ERR_REPEAT, err.(messages.KRBError).ErrorCode)
}

func TestVerifyAPREQWithChannelBindingConfigured(t *testing.T) {
	t.Parallel()

	cl := getClient(t)
	sname := types.PrincipalName{
		NameType:   nametype.KRB_NT_PRINCIPAL,
		NameString: []string{"HTTP", "host.test.gokrb5"},
	}
	b, _ := hex.DecodeString(fixture.Read(t, "../test/fixtures/gokrb5/http.keytab.hex"))
	kt := keytab.New()
	require.NoError(t, kt.Unmarshal(b))

	sentBinding := &gssapi.ChannelBinding{ApplicationData: []byte("tls-server-end-point:sent")}

	newSealedAPReq := func(t *testing.T) messages.APReq {
		t.Helper()

		st := time.Now().UTC()

		tkt, sessionKey, err := messages.NewTicket(cl.Credentials.CName(), cl.Credentials.Domain(),
			sname, "TEST.GOKRB5",
			types.NewKrbFlags(),
			kt,
			18,
			1,
			st,
			st,
			st.Add(time.Duration(24)*time.Hour),
			st.Add(time.Duration(48)*time.Hour),
		)
		require.NoError(t, err)

		a := newTestAuthenticator(t, *cl.Credentials)
		a.Cksum = types.Checksum{CksumType: chksumtype.GSSAPI, Checksum: testGSSAPIChecksum(sentBinding)}

		APReq, err := messages.NewAPReq(tkt, sessionKey, a)
		require.NoError(t, err)

		return APReq
	}

	t.Run("MatchingBindingConfigured", func(t *testing.T) {
		t.Parallel()

		APReq := newSealedAPReq(t)

		h, _ := types.GetHostAddress("127.0.0.1:1234")
		s := NewSettings(kt, ClientAddress(h), RequireChannelBinding(sentBinding))

		ok, creds, err := VerifyAPREQ(&APReq, s)
		assert.True(t, ok)
		assert.NoError(t, err)
		require.NotNil(t, creds)
		assert.Equal(t, cl.Credentials.CName(), creds.CName())
	})

	t.Run("MismatchedBindingConfigured", func(t *testing.T) {
		t.Parallel()

		APReq := newSealedAPReq(t)

		expectedBinding := &gssapi.ChannelBinding{ApplicationData: []byte("tls-server-end-point:want")}

		h, _ := types.GetHostAddress("127.0.0.1:1234")
		s := NewSettings(kt, ClientAddress(h), RequireChannelBinding(expectedBinding))

		ok, _, err := VerifyAPREQ(&APReq, s)
		require.False(t, ok)
		require.EqualError(t, err, "KRB Error: (36) KRB_AP_ERR_BADMATCH Ticket and authenticator don't match - channel binding mismatch")

		require.ErrorIs(t, err, ErrBadChannelBinding)

		var krberr messages.KRBError

		require.ErrorAs(t, err, &krberr)
		assert.Equal(t, errorcode.KRB_AP_ERR_BADMATCH, krberr.ErrorCode)
	})

	t.Run("NoBindingConfigured", func(t *testing.T) {
		t.Parallel()

		APReq := newSealedAPReq(t)

		h, _ := types.GetHostAddress("127.0.0.1:1234")
		s := NewSettings(kt, ClientAddress(h))

		ok, creds, err := VerifyAPREQ(&APReq, s)
		assert.True(t, ok)
		assert.NoError(t, err)
		require.NotNil(t, creds)
		assert.Equal(t, cl.Credentials.CName(), creds.CName())
	})
}

func TestVerifyChannelBindingShouldAcceptAMatchingBinding(t *testing.T) {
	t.Parallel()

	cb := &gssapi.ChannelBinding{ApplicationData: []byte("tls-server-end-point:test")}

	require.NoError(t, verifyChannelBinding(testAPReqWithChecksum(chksumtype.GSSAPI, testGSSAPIChecksum(cb)), cb))
}

func TestVerifyChannelBindingShouldReject(t *testing.T) {
	t.Parallel()

	sent := &gssapi.ChannelBinding{ApplicationData: []byte("tls-server-end-point:sent")}
	required := &gssapi.ChannelBinding{ApplicationData: []byte("tls-server-end-point:want")}

	unbound := testGSSAPIChecksum(nil)
	require.Equal(t, uint32(16), binary.LittleEndian.Uint32(unbound[:4]))
	require.Equal(t, make([]byte, 16), unbound[4:20])

	// lgthChecksum builds an otherwise well formed checksum whose four octet Lgth field declares the width given
	// rather than the 16 RFC 4121 Section 4.1.1 fixes.
	lgthChecksum := func(lgth uint32) []byte {
		c := testGSSAPIChecksum(required)
		binary.LittleEndian.PutUint32(c[:4], lgth)

		return c
	}

	testCases := []struct {
		name     string
		have     *messages.APReq
		expected string
	}{
		{name: "MismatchedBinding", have: testAPReqWithChecksum(chksumtype.GSSAPI, testGSSAPIChecksum(sent)), expected: "channel binding mismatch"},
		{
			// The checksum is built with a nil binding rather than as 24 zero bytes because an unbound initiator still
			// writes Lgth, which RFC 4121 Section 4.1.1 fixes at 16 as the width of the Bnd field regardless of whether
			// any bindings were supplied. Only Bnd itself goes to zero. A wholly zeroed checksum would be rejected for
			// its Lgth before the comparison this case is about was ever reached.
			name: "UnboundRequest", have: testAPReqWithChecksum(chksumtype.GSSAPI, unbound), expected: "channel binding mismatch",
		},
		{name: "AdvertisedButUnboundRequest", have: testAPReqAdvertisingCBT(t, nil), expected: "channel binding mismatch"},
		{name: "WrongType", have: testAPReqWithChecksum(chksumtype.HMAC_SHA1_96_AES256, make([]byte, 24)), expected: expectedMsgNoGSSAPIChecksum},
		{name: "TooShort", have: testAPReqWithChecksum(chksumtype.GSSAPI, make([]byte, 23)), expected: expectedMsgNoGSSAPIChecksum},
		{name: "Empty", have: testAPReqWithChecksum(chksumtype.GSSAPI, nil), expected: expectedMsgNoGSSAPIChecksum},
		{name: "ZeroLgth", have: testAPReqWithChecksum(chksumtype.GSSAPI, lgthChecksum(0)), expected: "declares a Bnd length of 0 rather than 16"},
		{name: "ShortLgth", have: testAPReqWithChecksum(chksumtype.GSSAPI, lgthChecksum(8)), expected: "declares a Bnd length of 8 rather than 16"},
		{name: "LongLgth", have: testAPReqWithChecksum(chksumtype.GSSAPI, lgthChecksum(32)), expected: "declares a Bnd length of 32 rather than 16"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := verifyChannelBinding(tc.have, required)
			require.ErrorIs(t, err, ErrBadChannelBinding)
			assert.Contains(t, err.Error(), tc.expected)
		})
	}
}

func TestSettingsRequireChannelBindingShouldDefaultToNil(t *testing.T) {
	t.Parallel()

	assert.Nil(t, NewSettings(nil).RequireChannelBinding())
}

func TestSettingsRequireChannelBindingShouldRoundTrip(t *testing.T) {
	t.Parallel()

	cb := &gssapi.ChannelBinding{ApplicationData: []byte("tls-exporter:test")}

	assert.Same(t, cb, NewSettings(nil, RequireChannelBinding(cb)).RequireChannelBinding())
}

func TestExtractDelegatedCredentialShouldDecrypt(t *testing.T) {
	t.Parallel()

	key := types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{0x0B}, 32)}
	cname := types.PrincipalName{NameType: nametype.KRB_NT_PRINCIPAL, NameString: []string{"testuser1"}}

	testCases := []struct {
		name   string
		subkey types.EncryptionKey
	}{
		{
			// The key RFC 4121 Section 4.1.1 mandates: "The EncryptedData field of the KRB_CRED message MUST be
			// encrypted in the session key of the ticket used to authenticate the context".
			name: "WithTheSessionKey",
		},
		{name: "WithTheSubkey", subkey: types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{0x0F}, 32)}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			creds := credentials.NewFromPrincipalName(cname, "TEST.GOKRB5")

			require.NoError(t, extractDelegatedCredential(testDelegatedAPReq(t, cname, "TEST.GOKRB5", key, tc.subkey), creds))

			cc, ok := creds.DelegatedCredentials()
			require.True(t, ok)
			assert.Equal(t, cname, cc.GetClientPrincipalName())
			require.Len(t, cc.Credentials, 1)
		})
	}
}

func TestExtractDelegatedCredentialShouldIgnore(t *testing.T) {
	t.Parallel()

	uninterpretable := testGSSAPIChecksum(nil)
	binary.LittleEndian.PutUint32(uninterpretable[:4], 8)

	testCases := []struct {
		name string
		have []byte
	}{
		{name: "RequestWithoutDelegation", have: testGSSAPIChecksum(nil)},
		{name: "UninterpretableChecksum", have: uninterpretable},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			creds := credentials.New("testuser1", "TEST.GOKRB5")

			require.NoError(t, extractDelegatedCredential(testAPReqWithChecksum(chksumtype.GSSAPI, tc.have), creds))

			_, ok := creds.DelegatedCredentials()
			assert.False(t, ok)
		})
	}
}

func TestExtractDelegatedCredentialShouldRejectABrokenDelegation(t *testing.T) {
	t.Parallel()

	key := types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{0x0B}, 32)}
	cname := types.PrincipalName{NameType: nametype.KRB_NT_PRINCIPAL, NameString: []string{"testuser1"}}

	testCases := []struct {
		name        string
		mutate      func(*messages.APReq)
		expectedMsg string
	}{
		{
			name:        "WrongDlgOpt",
			mutate:      func(r *messages.APReq) { binary.LittleEndian.PutUint16(r.Authenticator.Cksum.Checksum[24:26], 2) },
			expectedMsg: "delegation option identifier",
		},
		{
			name: "UndecryptableCredential",
			mutate: func(r *messages.APReq) {
				r.Ticket.DecryptedEncPart.Key = types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{0x01}, 32)}
			},
			expectedMsg: "could not decrypt",
		},
		{
			name: "CorruptCredential",
			mutate: func(r *messages.APReq) {
				cksum := r.Authenticator.Cksum.Checksum
				cksum[len(cksum)-1] ^= 0xFF
			},
			expectedMsg: "delegated credential",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			APReq := testDelegatedAPReq(t, cname, "TEST.GOKRB5", key, types.EncryptionKey{})
			tc.mutate(APReq)

			creds := credentials.New("testuser1", "TEST.GOKRB5")

			err := extractDelegatedCredential(APReq, creds)

			require.ErrorIs(t, err, ErrBadDelegation)
			assert.Contains(t, err.Error(), tc.expectedMsg)

			var krberr messages.KRBError

			require.ErrorAs(t, err, &krberr)
			assert.Equal(t, errorcode.KRB_AP_ERR_INAPP_CKSUM, krberr.ErrorCode)

			_, ok := creds.DelegatedCredentials()
			assert.False(t, ok, "a failed extraction must leave no partial credential behind")
		})
	}
}

// TestDelegationShouldRoundTripFromInitiatorToAcceptor is the demonstration that the two halves agree. The
// initiator's checksum construction and the acceptor's extraction were written against RFC 4121 Section 4.1.1
// independently; this asserts they meet.
//
// The forwarded TGT is synthesized rather than fetched: what is under test is the KRB_CRED encoding, the checksum
// layout and the key agreement, none of which involve the KDC. cl.ForwardedTGT has its own coverage in
// client/forwarding_test.go.
func TestDelegationShouldRoundTripFromInitiatorToAcceptor(t *testing.T) {
	t.Parallel()

	cname := types.PrincipalName{NameType: nametype.KRB_NT_PRINCIPAL, NameString: []string{"testuser1"}}
	sessionKey := types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{0x0B}, 32)}
	fwdKey := types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{0x0C}, 32)}

	dep := messages.EncKDCRepPart{
		Key:      fwdKey,
		Flags:    types.NewKrbFlags(),
		AuthTime: time.Now().UTC().Add(-time.Hour),
		EndTime:  time.Now().UTC().Add(time.Hour),
		SRealm:   "TEST.GOKRB5",
		SName:    types.PrincipalName{NameType: nametype.KRB_NT_SRV_INST, NameString: []string{"krbtgt", "TEST.GOKRB5"}},
	}
	fwdTkt := messages.Ticket{TktVNO: 5, Realm: "TEST.GOKRB5", SName: dep.SName}

	cred, err := messages.NewKRBCred([]messages.Ticket{fwdTkt},
		[]messages.KrbCredInfo{messages.NewKrbCredInfo(dep, cname, "TEST.GOKRB5")}, sessionKey)
	require.NoError(t, err)

	deleg, err := cred.Marshal()
	require.NoError(t, err)

	cksum, err := (&gssapi.AuthenticatorChecksum{Flags: gssapi.ContextFlagInteg, Deleg: deleg}).Marshal()
	require.NoError(t, err)

	APReq := &messages.APReq{
		Ticket: messages.Ticket{
			Realm:            "TEST.GOKRB5",
			SName:            types.PrincipalName{NameType: 1, NameString: []string{"HTTP", "host.test.gokrb5"}},
			DecryptedEncPart: messages.EncTicketPart{Key: sessionKey},
		},
		Authenticator: types.Authenticator{
			Cksum: types.Checksum{CksumType: chksumtype.GSSAPI, Checksum: cksum},
		},
	}

	creds := credentials.NewFromPrincipalName(cname, "TEST.GOKRB5")
	require.NoError(t, extractDelegatedCredential(APReq, creds))

	cc, ok := creds.DelegatedCredentials()
	require.True(t, ok, "the acceptor must have taken the delegated credential")

	assert.Equal(t, cname, cc.GetClientPrincipalName())
	assert.Equal(t, "TEST.GOKRB5", cc.GetClientRealm())
	require.Len(t, cc.Credentials, 1)
	assert.Equal(t, fwdKey, cc.Credentials[0].Key, "the forwarded TGT's session key must survive the round trip")
	assert.Equal(t, []string{"krbtgt", "TEST.GOKRB5"}, cc.Credentials[0].Server.PrincipalName.NameString)
}

// TestVerifyChannelBindingSupportShouldRejectOnlyWhenBothConditionsHold pins the MS-KILE Section 3.4.5.3 rule this
// mode implements: reject when the binding is all zero AND the client does not advertise KERB_AP_OPTIONS_CBT.
// Either condition alone is not a rejection, which is exactly what makes this weaker than verifyChannelBinding.
func TestVerifyChannelBindingSupportShouldRejectOnlyWhenBothConditionsHold(t *testing.T) {
	t.Parallel()

	bound := &gssapi.ChannelBinding{ApplicationData: []byte("tls-server-end-point:test")}

	testCases := []struct {
		name     string
		have     *messages.APReq
		expected error
	}{
		{name: "UnboundAndUnadvertisedIsRejected", have: testAPReqWithChecksum(chksumtype.GSSAPI, testGSSAPIChecksum(nil)), expected: ErrBadChannelBinding},
		{name: "UnboundButAdvertisedIsAccepted", have: testAPReqAdvertisingCBT(t, nil)},
		{name: "BoundIsAcceptedEvenWithoutTheAdvertisement", have: testAPReqWithChecksum(chksumtype.GSSAPI, testGSSAPIChecksum(bound))},
		{name: "BoundAndAdvertisedIsAccepted", have: testAPReqAdvertisingCBT(t, bound)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := verifyChannelBindingSupport(tc.have)

			require.ErrorIs(t, err, tc.expected)

			if tc.expected != nil {
				assert.Contains(t, err.Error(), "KERB_AP_OPTIONS_CBT")
			}
		})
	}
}

func TestSettingsRequireChannelBindingSupportShouldDefaultToFalse(t *testing.T) {
	t.Parallel()

	assert.False(t, NewSettings(nil).RequireChannelBindingSupport())
	assert.True(t, NewSettings(nil, RequireChannelBindingSupport(true)).RequireChannelBindingSupport())
}

func TestVerifyAPREQWithUnparseableAuthorizationDataAndNoLogger(t *testing.T) {
	t.Parallel()

	cl := getClient(t)
	sname := types.PrincipalName{
		NameType:   nametype.KRB_NT_PRINCIPAL,
		NameString: []string{"HTTP", "host.test.gokrb5"},
	}

	b, _ := hex.DecodeString(fixture.Read(t, "../test/fixtures/gokrb5/http.keytab.hex"))
	kt := keytab.New()
	require.NoError(t, kt.Unmarshal(b))

	st := time.Now().UTC()

	tkt, sessionKey, err := messages.NewTicket(cl.Credentials.CName(), cl.Credentials.Domain(),
		sname, "TEST.GOKRB5",
		types.NewKrbFlags(),
		kt,
		18,
		1,
		st,
		st,
		st.Add(time.Duration(24)*time.Hour),
		st.Add(time.Duration(48)*time.Hour),
	)
	require.NoError(t, err)

	require.NoError(t, tkt.DecryptEncPart(kt, &sname))

	etp := tkt.DecryptedEncPart
	etp.AuthorizationData = types.AuthorizationData{
		{ADType: adtype.ADIfRelevant, ADData: []byte{0xFF, 0xFF, 0xFF}},
	}
	tkt.EncPart = resealEncTicketPart(t, etp, kt, sname)

	APReq, err := messages.NewAPReq(tkt, sessionKey, newTestAuthenticator(t, *cl.Credentials))
	require.NoError(t, err)

	h, _ := types.GetHostAddress("127.0.0.1:1234")
	s := NewSettings(kt, ClientAddress(h))

	require.NotPanics(t, func() {
		ok, _, err := VerifyAPREQ(&APReq, s)

		assert.True(t, ok)
		assert.NoError(t, err)
	})
}

// TestVerifyAPREQReplayWithRewrittenTicketSName covers the replay cache being keyed on the ticket's plaintext
// service name. That field sits outside the KDC-sealed EncTicketPart and is covered by no checksum, and when
// KeytabPrincipal overrides the keytab lookup it is used for nothing else, so rewriting it must not change whether
// an authenticator is recognized as one that has already been presented.
//
// RFC 4120 Section 3.2.3 requires as much: "If a server loses track of authenticators presented within the allowable
// clock skew, it MUST reject all requests until the clock skew interval has passed".
func TestVerifyAPREQReplayWithRewrittenTicketSName(t *testing.T) {
	sname := types.PrincipalName{
		NameType:   nametype.KRB_NT_PRINCIPAL,
		NameString: []string{"HTTP", "host.test.gokrb5"},
	}

	b, err := hex.DecodeString(fixture.Read(t, "../test/fixtures/gokrb5/http.keytab.hex"))
	require.NoError(t, err)

	kt := keytab.New()
	require.NoError(t, kt.Unmarshal(b))

	cname := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "replayrewriteuser")

	st := time.Now().UTC()

	tkt, sessionKey, err := messages.NewTicket(cname, "TEST.GOKRB5",
		sname, "TEST.GOKRB5",
		types.NewKrbFlags(),
		kt,
		18,
		1,
		st,
		st,
		st.Add(time.Duration(24)*time.Hour),
		st.Add(time.Duration(48)*time.Hour),
	)
	require.NoError(t, err)

	auth, err := types.NewAuthenticator("TEST.GOKRB5", cname)
	require.NoError(t, err)

	apReq, err := messages.NewAPReq(tkt, sessionKey, auth)
	require.NoError(t, err)

	wire, err := apReq.Marshal()
	require.NoError(t, err)

	h, _ := types.GetHostAddress("127.0.0.1:1234")
	s := NewSettings(kt, ClientAddress(h), KeytabPrincipal("HTTP/host.test.gokrb5"))

	verify := func(t *testing.T, b []byte) (bool, error) {
		t.Helper()

		var a messages.APReq
		require.NoError(t, a.Unmarshal(b))

		ok, _, err := VerifyAPREQ(&a, s)

		return ok, err
	}

	ok, err := verify(t, wire)
	require.NoError(t, err)
	require.True(t, ok, "the first presentation is not a replay")

	ok, err = verify(t, wire)
	require.False(t, ok)
	require.EqualError(t, err, "KRB Error: (34) KRB_AP_ERR_REPEAT Request is a replay - replay detected")

	var tampered messages.APReq
	require.NoError(t, tampered.Unmarshal(wire))

	tampered.Ticket.SName = types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "HTTP/anything-at-all")

	tamperedWire, err := tampered.Marshal()
	require.NoError(t, err)

	ok, err = verify(t, tamperedWire)
	assert.False(t, ok, "rewriting the ticket's unauthenticated SName must not defeat replay detection")
	assert.EqualError(t, err, "KRB Error: (34) KRB_AP_ERR_REPEAT Request is a replay - replay detected")

	ok, err = verify(t, wire)
	assert.False(t, ok, "the entry for the original presentation must survive a presentation under another name")
	assert.EqualError(t, err, "KRB Error: (34) KRB_AP_ERR_REPEAT Request is a replay - replay detected")
}

func TestVerifyAPREQShouldRefuseAReplayToAnotherNameWithTheSameKey(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name string
		have []func(*Settings)
	}{
		{name: "Default"},
		{name: "DistinctAuthenticators", have: []func(*Settings){AcceptDistinctAuthenticatorsWithSameTime(true)}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			b, err := hex.DecodeString(fixture.Read(t, "../test/fixtures/gokrb5/http.keytab.hex"))
			require.NoError(t, err)

			kt := keytab.New()
			require.NoError(t, kt.Unmarshal(b))

			for _, e := range slices.Clone(kt.Entries) {
				e.Principal.Components = []string{"cifs", "host.test.gokrb5"}
				kt.Entries = append(kt.Entries, e)
			}

			sname := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "HTTP/host.test.gokrb5")
			cname := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "replayalias"+tc.name)
			st := time.Now().UTC()

			tkt, sessionKey, err := messages.NewTicket(cname, "TEST.GOKRB5", sname, "TEST.GOKRB5", types.NewKrbFlags(), kt, 18, 1,
				st, st, st.Add(time.Hour), st.Add(time.Hour))
			require.NoError(t, err)

			auth, err := types.NewAuthenticator("TEST.GOKRB5", cname)
			require.NoError(t, err)

			apReq, err := messages.NewAPReq(tkt, sessionKey, auth)
			require.NoError(t, err)

			s := NewSettings(kt, tc.have...)

			ok, _, err := VerifyAPREQ(&apReq, s)
			require.NoError(t, err)
			require.True(t, ok)

			apReq.Ticket.SName = types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "cifs/host.test.gokrb5")

			ok, _, err = VerifyAPREQ(&apReq, s)
			assert.False(t, ok)
			assert.EqualError(t, err, "KRB Error: (34) KRB_AP_ERR_REPEAT Request is a replay - replay detected")
		})
	}
}

func testAPReqWithChecksum(cksumType int32, checksum []byte) *messages.APReq {
	return &messages.APReq{
		Ticket: messages.Ticket{
			Realm: "EXAMPLE.ORG",
			SName: types.PrincipalName{NameType: 1, NameString: []string{"HTTP", "host.example.org"}},
		},
		Authenticator: types.Authenticator{
			Cksum: types.Checksum{CksumType: cksumType, Checksum: checksum},
		},
	}
}

func testGSSAPIChecksum(cb *gssapi.ChannelBinding) []byte {
	c := make([]byte, 24)
	binary.LittleEndian.PutUint32(c[:4], 16)

	bnd := cb.Bnd()
	copy(c[4:20], bnd[:])

	return c
}

func testDelegatedAPReq(t *testing.T, cname types.PrincipalName, crealm string, key types.EncryptionKey, subkey types.EncryptionKey) *messages.APReq {
	t.Helper()

	info := messages.KrbCredInfo{
		Key:     types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{0x0C}, 32)},
		PRealm:  crealm,
		PName:   cname,
		SRealm:  crealm,
		SName:   types.PrincipalName{NameType: nametype.KRB_NT_SRV_INST, NameString: []string{"krbtgt", crealm}},
		EndTime: time.Now().UTC().Add(time.Hour),
	}
	tkt := messages.Ticket{TktVNO: 5, Realm: crealm, SName: info.SName}

	credKey := key
	if len(subkey.KeyValue) > 0 {
		credKey = subkey
	}

	cred, err := messages.NewKRBCred([]messages.Ticket{tkt}, []messages.KrbCredInfo{info}, credKey)
	require.NoError(t, err)

	deleg, err := cred.Marshal()
	require.NoError(t, err)

	cksum, err := (&gssapi.AuthenticatorChecksum{Deleg: deleg}).Marshal()
	require.NoError(t, err)

	return &messages.APReq{
		Ticket: messages.Ticket{
			Realm:            crealm,
			SName:            types.PrincipalName{NameType: 1, NameString: []string{"HTTP", "host.test.gokrb5"}},
			DecryptedEncPart: messages.EncTicketPart{Key: key},
		},
		Authenticator: types.Authenticator{
			Cksum:  types.Checksum{CksumType: chksumtype.GSSAPI, Checksum: cksum},
			SubKey: subkey,
		},
	}
}

func newTestAuthenticator(t *testing.T, creds credentials.Credentials) types.Authenticator {
	auth, _ := types.NewAuthenticator(creds.Domain(), creds.CName())
	require.NoError(t, auth.GenerateSeqNumberAndSubKey(18, 32))

	return auth
}

func getClient(t *testing.T) *client.Client {
	b, err := hex.DecodeString(fixture.Read(t, "../test/fixtures/gokrb5/testuser1.keytab.hex"))
	require.NoError(t, err)

	kt := keytab.New()
	require.NoError(t, kt.Unmarshal(b))

	c, err := config.NewFromString(fixture.Read(t, "../test/fixtures/gokrb5/krb5.conf"))
	require.NoError(t, err)

	cl := client.NewWithKeytab("testuser1", "TEST.GOKRB5", kt, c)

	return cl
}

func testAPReqAdvertisingCBT(t *testing.T, cb *gssapi.ChannelBinding) *messages.APReq {
	t.Helper()

	r := testAPReqWithChecksum(chksumtype.GSSAPI, testGSSAPIChecksum(cb))

	ad, err := types.ADAPOptions(types.ADAPOptionsCBT).AuthorizationData()
	require.NoError(t, err)

	r.Authenticator.AuthorizationData = ad

	return r
}

func resealEncTicketPart(t *testing.T, etp messages.EncTicketPart, kt *keytab.Keytab, sname types.PrincipalName) types.EncryptedData {
	t.Helper()

	b, err := asn1.Marshal(etp, asn1.WithMarshalSlicePreserveTypes(true), asn1.WithMarshalSliceAllowStrings(true))
	require.NoError(t, err)

	b = asn1tools.AddASNAppTag(b, asn1apptag.EncTicketPart)

	key, _, err := kt.GetEncryptionKey(sname, "TEST.GOKRB5", 1, 18)
	require.NoError(t, err)

	ed, err := crypto.GetEncryptedData(b, key, keyusage.KDC_REP_TICKET, 1)
	require.NoError(t, err)

	return ed
}
