// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package spnego

import (
	"encoding/binary"
	"encoding/hex"
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/asn1tools"
	"github.com/go-krb5/krb5/client"
	"github.com/go-krb5/krb5/config"
	"github.com/go-krb5/krb5/credentials"
	"github.com/go-krb5/krb5/gssapi"
	"github.com/go-krb5/krb5/iana/chksumtype"
	"github.com/go-krb5/krb5/iana/errorcode"
	"github.com/go-krb5/krb5/iana/flags"
	"github.com/go-krb5/krb5/iana/msgtype"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/internal/fixture"
	"github.com/go-krb5/krb5/keytab"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/service"
	"github.com/go-krb5/krb5/types"
)

// RFC 5896 Section 5.
func TestDelegationPolicyShouldExamineTheTicketThatIsSent(t *testing.T) {
	t.Parallel()

	allowed := types.NewKrbFlags()
	types.SetFlag(&allowed, flags.OKAsDelegate)

	cl := mutualClientWithFlags(t, allowed)

	tkt, _, ok := cl.GetCachedTicket(impersonationSPN)
	require.True(t, ok)
	assert.True(t, delegationRequested(cl, tkt, []int{gssapi.ContextFlagDelegPolicy}))

	tkt.EncPart.Cipher = []byte("another ticket for the same service")
	assert.False(t, delegationRequested(cl, tkt, []int{gssapi.ContextFlagDelegPolicy}))
}

func TestKRB5TokenUnmarshal(t *testing.T) {
	t.Parallel()

	b, err := hex.DecodeString(KRB5TokenHex)
	require.NoError(t, err)

	var mt KRB5Token

	require.NoError(t, mt.Unmarshal(b))

	assert.Equal(t, gssapi.OIDKRB5.OID(), mt.OID)
	assert.Equal(t, []byte{1, 0}, mt.tokID)
	assert.Equal(t, msgtype.KRB_AP_REQ, mt.APReq.MsgType)
	assert.Equal(t, int32(0), mt.KRBError.ErrorCode)
	assert.Equal(t, int32(18), mt.APReq.EncryptedAuthenticator.EType)
}

func TestKRB5TokenNewAuthenticatorChksum(t *testing.T) {
	t.Parallel()

	b, err := hex.DecodeString(AuthChksum)
	require.NoError(t, err)

	cb, err := newAuthenticatorChksum([]int{gssapi.ContextFlagInteg, gssapi.ContextFlagConf}, nil, nil)
	require.NoError(t, err)
	assert.Equal(t, b, cb)
}

func TestKRB5TokenNewAuthenticatorWithSubkeyGeneration(t *testing.T) {
	t.Parallel()

	var etypeID int32 = 18

	keyLen := 32

	a, err := krb5TokenAuthenticator(getClient(t), "TEST.GOKRB5", types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "testuser1"), messages.Ticket{}, types.EncryptionKey{},
		[]int{gssapi.ContextFlagInteg, gssapi.ContextFlagConf}, nil)
	require.NoError(t, err)

	require.NoError(t, a.GenerateSeqNumberAndSubKey(etypeID, keyLen))
	assert.Equal(t, int32(32771), a.Cksum.CksumType)
	assert.Equal(t, etypeID, a.SubKey.KeyType)
	assert.Equal(t, keyLen, len(a.SubKey.KeyValue))

	var nz bool

	for _, b := range a.SubKey.KeyValue {
		if b != byte(0) {
			nz = true
		}
	}

	assert.True(t, nz)

	assert.Condition(t, assert.Comparison(func() bool {
		return a.SeqNumber > 0
	}))

	assert.Condition(t, assert.Comparison(func() bool {
		return a.SeqNumber <= math.MaxUint32
	}))
}

func TestKRB5TokenNewAuthenticator(t *testing.T) {
	t.Parallel()

	a, err := krb5TokenAuthenticator(getClient(t), "TEST.GOKRB5", types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "testuser1"), messages.Ticket{}, types.EncryptionKey{},
		[]int{gssapi.ContextFlagInteg, gssapi.ContextFlagConf}, nil)
	require.NoError(t, err)

	assert.Equal(t, int32(32771), a.Cksum.CksumType)
	assert.Equal(t, int32(0), a.SubKey.KeyType)
	assert.Nil(t, a.SubKey.KeyValue)

	assert.Condition(t, assert.Comparison(func() bool {
		return a.SeqNumber > 0
	}))

	assert.Condition(t, assert.Comparison(func() bool {
		return a.SeqNumber <= math.MaxUint32
	}))
}

func TestNewAPREQKRB5TokenAndMarshal(t *testing.T) {
	t.Parallel()

	creds := credentials.New("hftsai", athenaRealm)
	creds.SetCName(types.PrincipalName{NameType: nametype.KRB_NT_PRINCIPAL, NameString: testPrincipalName})
	cl := client.Client{
		Credentials: creds,
	}

	var tkt messages.Ticket

	b, err := hex.DecodeString(fixture.ASN1(t, "ticket"))
	require.NoError(t, err)

	require.NoError(t, tkt.Unmarshal(b))

	key := types.EncryptionKey{
		KeyType:  18,
		KeyValue: make([]byte, 32),
	}

	mt, err := NewKRB5TokenAPREQ(&cl, tkt, key, []int{gssapi.ContextFlagInteg, gssapi.ContextFlagConf}, []int{})
	require.NoError(t, err)

	mb, err := mt.Marshal()
	require.NoError(t, err)

	require.NoError(t, mt.Unmarshal(mb))

	assert.Equal(t, asn1.ObjectIdentifier{1, 2, 840, 113554, 1, 2, 2}, mt.OID)
	assert.Equal(t, []byte{1, 0}, mt.tokID)
	assert.Equal(t, msgtype.KRB_AP_REQ, mt.APReq.MsgType)
	assert.Equal(t, int32(0), mt.KRBError.ErrorCode)
	assert.Equal(t, athenaRealm, mt.APReq.Ticket.Realm)
	assert.Equal(t, testPrincipalName, mt.APReq.Ticket.SName.NameString)
	assert.Equal(t, int32(18), mt.APReq.EncryptedAuthenticator.EType)
}

func TestNewNegTokenInitKRB5ShouldForwardChannelBindingToTheSealedAPREQ(t *testing.T) {
	t.Parallel()

	creds := credentials.New("hftsai", athenaRealm)
	creds.SetCName(types.PrincipalName{NameType: nametype.KRB_NT_PRINCIPAL, NameString: testPrincipalName})
	cl := &client.Client{Credentials: creds}

	var tkt messages.Ticket

	b, err := hex.DecodeString(fixture.ASN1(t, "ticket"))
	require.NoError(t, err)
	require.NoError(t, tkt.Unmarshal(b))

	key := types.EncryptionKey{
		KeyType:  18,
		KeyValue: make([]byte, 32),
	}

	cb := &gssapi.ChannelBinding{ApplicationData: []byte("tls-server-end-point:test")}

	sealedBnd := func(t *testing.T, nti NegTokenInit) []byte {
		t.Helper()

		var mt KRB5Token

		require.NoError(t, mt.Unmarshal(nti.MechTokenBytes))
		require.NoError(t, mt.APReq.DecryptAuthenticator(key))
		require.Equal(t, chksumtype.GSSAPI, mt.APReq.Authenticator.Cksum.CksumType)
		require.Len(t, mt.APReq.Authenticator.Cksum.Checksum, 24)

		return mt.APReq.Authenticator.Cksum.Checksum[4:20]
	}

	bound, err := NewNegTokenInitKRB5(cl, tkt, key, ChannelBinding(cb))
	require.NoError(t, err)

	unbound, err := NewNegTokenInitKRB5(cl, tkt, key)
	require.NoError(t, err)

	boundBnd := sealedBnd(t, bound)
	unboundBnd := sealedBnd(t, unbound)

	bnd := cb.Bnd()
	assert.Equal(t, bnd[:], boundBnd, "the AP_REQ sealed with ChannelBinding must carry the binding's Bnd hash")
	assert.Equal(t, make([]byte, 16), unboundBnd, "the AP_REQ sealed without ChannelBinding must carry the all-zero Bnd meaning no channel bindings")
	assert.NotEqual(t, boundBnd, unboundBnd)
}

func TestNewAuthenticatorChksumShouldCarryTheBnd(t *testing.T) {
	t.Parallel()

	cb := &gssapi.ChannelBinding{ApplicationData: []byte("tls-server-end-point:test")}
	bnd := cb.Bnd()

	testCases := []struct {
		name     string
		have     *gssapi.ChannelBinding
		expected []byte
	}{
		{name: "WithAChannelBinding", have: cb, expected: bnd[:]},
		{name: "WithoutAChannelBinding", have: nil, expected: make([]byte, 16)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			c, err := newAuthenticatorChksum([]int{gssapi.ContextFlagInteg, gssapi.ContextFlagConf}, tc.have, nil)
			require.NoError(t, err)

			require.Len(t, c, 24)
			assert.Equal(t, uint32(16), binary.LittleEndian.Uint32(c[:4]))
			assert.Equal(t, tc.expected, c[4:20])
			assert.Equal(t, uint32(gssapi.ContextFlagInteg|gssapi.ContextFlagConf), binary.LittleEndian.Uint32(c[20:24]))
		})
	}
}

// TestNewAuthenticatorChksumShouldCarryTheDelegatedCredential asserts the delegation fields of RFC 4121 Section
// 4.1.1 follow Flags when a credential is supplied. The refusal this replaces existed because those fields used to
// be emitted zeroed.
func TestNewAuthenticatorChksumShouldCarryTheDelegatedCredential(t *testing.T) {
	t.Parallel()

	deleg := []byte("a marshaled KRB_CRED")

	c, err := newAuthenticatorChksum([]int{gssapi.ContextFlagInteg}, nil, deleg)
	require.NoError(t, err)

	require.Len(t, c, 28+len(deleg))
	assert.Equal(t, uint32(gssapi.ContextFlagInteg|gssapi.ContextFlagDeleg), binary.LittleEndian.Uint32(c[20:24]))
	assert.Equal(t, uint16(1), binary.LittleEndian.Uint16(c[24:26]))
	assert.Equal(t, deleg, c[28:])
}

func TestNewAuthenticatorChksumShouldStillRefuseTheFlagWithoutACredential(t *testing.T) {
	t.Parallel()

	c, err := newAuthenticatorChksum([]int{gssapi.ContextFlagDeleg}, nil, nil)

	require.ErrorIs(t, err, gssapi.ErrDelegationMissing)
	assert.Nil(t, c)
}

func TestNewKRB5TokenAPREQShouldSurfaceADelegationFailure(t *testing.T) {
	t.Parallel()

	c, err := config.NewFromString(fixture.Read(t, "../test/fixtures/gokrb5/krb5.conf"))
	require.NoError(t, err)

	var cleared bool

	for i := range c.Realms {
		if c.Realms[i].Realm == "TEST.GOKRB5" {
			c.Realms[i].KDC = nil
			cleared = true

			break
		}
	}

	require.True(t, cleared, "test fixture must clear the KDC list of the realm it authenticates against")

	cl := client.NewWithPassword("testuser1", "TEST.GOKRB5", "passwordvalue", c)

	var tkt messages.Ticket

	b, err := hex.DecodeString(fixture.ASN1(t, "ticket"))
	require.NoError(t, err)
	require.NoError(t, tkt.Unmarshal(b))

	key := types.EncryptionKey{KeyType: 18, KeyValue: make([]byte, 32)}

	start := time.Now()
	mt, err := NewKRB5TokenAPREQ(cl, tkt, key, []int{gssapi.ContextFlagDeleg}, []int{})
	elapsed := time.Since(start)

	require.Error(t, err)
	assert.ErrorContains(t, err, "obtaining a forwarded TGT to delegate",
		"the error must name the propagation hop it traveled, not just any failure")
	assert.ErrorContains(t, err, "does not have any defined KDCs",
		"the error must name the underlying cause")
	assert.NotErrorIs(t, err, client.ErrNotForwardable,
		"a missing KDC must not be classified as a non-forwardable TGT")
	assert.Empty(t, mt.APReq.Ticket.Realm, "no usable token is returned alongside the error")
	assert.Less(t, elapsed, 1*time.Second,
		"a client with no KDCs configured must be rejected locally, without attempting a KDC round trip")
}

// RFC 8062 Section 6.
func TestNewKRB5TokenAPREQShouldRefuseAnIdentityForAnAnonymousContext(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		flags    []int
		realm    string
		cname    types.PrincipalName
		expected error
	}{
		{name: "Identity", flags: []int{gssapi.ContextFlagInteg, gssapi.ContextFlagAnon}, realm: "TEST.GOKRB5", cname: types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "testuser1"), expected: gssapi.ErrNotAnonymous},
		{name: "IdentityWithCombinedFlags", flags: []int{gssapi.ContextFlagInteg | gssapi.ContextFlagAnon}, realm: "TEST.GOKRB5", cname: types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "testuser1"), expected: gssapi.ErrNotAnonymous},
		{name: "IdentityWithoutTheFlag", flags: []int{gssapi.ContextFlagInteg}, realm: "TEST.GOKRB5", cname: types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "testuser1")},
		{name: "AnonymousInARealm", flags: []int{gssapi.ContextFlagAnon}, realm: "TEST.GOKRB5", cname: types.AnonymousPrincipalName(), expected: gssapi.ErrNotAnonymous},
		{name: "Anonymous", flags: []int{gssapi.ContextFlagAnon}, realm: types.AnonymousRealm, cname: types.AnonymousPrincipalName()},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			imp, _ := impersonation(t)
			imp.CRealm, imp.CName = tc.realm, tc.cname

			mt, err := NewKRB5TokenAPREQ(getClient(t), imp.Ticket, imp.SessionKey, tc.flags, nil, OnBehalfOf(imp))
			require.ErrorIs(t, err, tc.expected)

			if tc.expected != nil {
				assert.Empty(t, mt.APReq.Ticket.SName.NameString)
			}
		})
	}
}

func TestNewKRB5TokenAPREQShouldHonorTheDelegationOption(t *testing.T) {
	t.Parallel()

	cl := ccacheClient(t, true)

	var tkt messages.Ticket

	b, err := hex.DecodeString(fixture.ASN1(t, "ticket"))
	require.NoError(t, err)
	require.NoError(t, tkt.Unmarshal(b))

	key := types.EncryptionKey{KeyType: 18, KeyValue: make([]byte, 32)}

	_, err = NewKRB5TokenAPREQ(cl, tkt, key, []int{gssapi.ContextFlagInteg}, nil, Delegation())

	require.Error(t, err)
	assert.ErrorContains(t, err, "obtaining a forwarded TGT to delegate",
		"Delegation() passed to NewKRB5TokenAPREQ must reach the forwarding exchange")
}

func TestNewKRB5TokenAPREQShouldNotDelegateWithoutTheOption(t *testing.T) {
	t.Parallel()

	cl := ccacheClient(t, true)

	var tkt messages.Ticket

	b, err := hex.DecodeString(fixture.ASN1(t, "ticket"))
	require.NoError(t, err)
	require.NoError(t, tkt.Unmarshal(b))

	key := types.EncryptionKey{KeyType: 18, KeyValue: make([]byte, 32)}

	mt, err := NewKRB5TokenAPREQ(cl, tkt, key, []int{gssapi.ContextFlagInteg}, nil)
	require.NoError(t, err)

	require.NoError(t, mt.APReq.DecryptAuthenticator(key))

	assert.Equal(t, chksumtype.GSSAPI, mt.APReq.Authenticator.Cksum.CksumType)
	assert.Len(t, mt.APReq.Authenticator.Cksum.Checksum, 24,
		"a token that was not asked to delegate must carry no delegation fields")
}

func TestNewKRB5TokenAPREQShouldReturnAMatchableErrNotForwardable(t *testing.T) {
	t.Parallel()

	cl := ccacheClient(t, false)

	var tkt messages.Ticket

	b, err := hex.DecodeString(fixture.ASN1(t, "ticket"))
	require.NoError(t, err)
	require.NoError(t, tkt.Unmarshal(b))

	key := types.EncryptionKey{KeyType: 18, KeyValue: make([]byte, 32)}

	_, err = NewKRB5TokenAPREQ(cl, tkt, key, []int{gssapi.ContextFlagDeleg}, nil)

	require.Error(t, err)
	require.ErrorIs(t, err, client.ErrNotForwardable,
		"the sentinel must survive every wrap between client.ForwardedTGT and NewKRB5TokenAPREQ")
	assert.ErrorContains(t, err, "forwardable = true",
		"the error must still name the setting that fixes it")
}

func TestNewNegTokenInitKRB5ShouldReturnAMatchableErrNotForwardable(t *testing.T) {
	t.Parallel()

	cl := ccacheClient(t, false)

	var tkt messages.Ticket

	b, err := hex.DecodeString(fixture.ASN1(t, "ticket"))
	require.NoError(t, err)
	require.NoError(t, tkt.Unmarshal(b))

	key := types.EncryptionKey{KeyType: 18, KeyValue: make([]byte, 32)}

	_, err = NewNegTokenInitKRB5(cl, tkt, key, Delegation())

	require.Error(t, err)
	require.ErrorIs(t, err, client.ErrNotForwardable)
}

func TestDelegationFlaggedShouldTestTheBit(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		flags    []int
		expected bool
	}{
		{"ShouldDetectTheFlagOnItsOwn", []int{gssapi.ContextFlagDeleg}, true},
		{"ShouldDetectTheFlagCombinedIntoOneElement", []int{gssapi.ContextFlagDeleg | gssapi.ContextFlagInteg}, true},
		{"ShouldDetectTheFlagAlongsideOthers", []int{gssapi.ContextFlagInteg, gssapi.ContextFlagDeleg}, true},
		{"ShouldNotDetectOtherFlagsCombined", []int{gssapi.ContextFlagInteg | gssapi.ContextFlagConf}, false},
		{"ShouldNotDetectOtherFlags", []int{gssapi.ContextFlagInteg, gssapi.ContextFlagConf}, false},
		{"ShouldNotDetectAnythingInNoFlags", nil, false},
		{"ShouldDetectThePolicyFlagOnItsOwn", []int{gssapi.ContextFlagDelegPolicy}, true},
		{"ShouldDetectThePolicyFlagCombinedIntoOneElement", []int{gssapi.ContextFlagDelegPolicy | gssapi.ContextFlagInteg}, true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.expected, delegationFlagged(tc.flags))
		})
	}
}

func TestNewKRB5TokenAPREQShouldRequestMutualAuthenticationInBothPlaces(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name      string
		flags     []int
		optionsAP []int
		opts      []KRB5TokenOption
		expected  bool
	}{
		{"ShouldRequestItWithTheOption", []int{gssapi.ContextFlagInteg}, nil, []KRB5TokenOption{MutualAuthentication()}, true},
		{"ShouldRequestItWithTheContextFlag", []int{gssapi.ContextFlagInteg, gssapi.ContextFlagMutual}, nil, nil, true},
		{"ShouldRequestItWithTheContextFlagCombinedIntoOneElement", []int{gssapi.ContextFlagInteg | gssapi.ContextFlagMutual}, nil, nil, true},
		{"ShouldRequestItWithTheAPOption", []int{gssapi.ContextFlagInteg}, []int{flags.APOptionMutualRequired}, nil, true},
		{"ShouldRequestItOnceWithEverySource", []int{gssapi.ContextFlagMutual}, []int{flags.APOptionMutualRequired}, []KRB5TokenOption{MutualAuthentication()}, true},
		{"ShouldNotRequestItUnasked", []int{gssapi.ContextFlagInteg, gssapi.ContextFlagConf}, []int{flags.APOptionUseSessionKey}, nil, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			flagged, required := mutualMarkers(t, tc.flags, tc.optionsAP, tc.opts...)

			assert.Equal(t, tc.expected, flagged, "GSS_C_MUTUAL_FLAG in the authenticator checksum")
			assert.Equal(t, tc.expected, required, "the MUTUAL-REQUIRED AP option")
		})
	}
}

func TestNewKRB5TokenAPREQShouldNotModifyTheCallersSlicesForMutualAuthentication(t *testing.T) {
	t.Parallel()

	flagsBacking := make([]int, 4)
	flagsBacking[0] = gssapi.ContextFlagInteg
	optionsBacking := make([]int, 4)

	mutualMarkers(t, flagsBacking[:1], optionsBacking[:0], MutualAuthentication())

	assert.Equal(t, []int{gssapi.ContextFlagInteg, 0, 0, 0}, flagsBacking, "the spare capacity of the flags must be untouched")
	assert.Equal(t, []int{0, 0, 0, 0}, optionsBacking, "the spare capacity of the AP options must be untouched")
}

func TestNewNegTokenInitKRB5ShouldPassMutualAuthenticationOn(t *testing.T) {
	t.Parallel()

	cl := ccacheClient(t, true)

	var tkt messages.Ticket

	b, err := hex.DecodeString(fixture.ASN1(t, "ticket"))
	require.NoError(t, err)
	require.NoError(t, tkt.Unmarshal(b))

	key := types.EncryptionKey{KeyType: 18, KeyValue: make([]byte, 32)}

	for _, mutual := range []bool{false, true} {
		var opts []KRB5TokenOption
		if mutual {
			opts = append(opts, MutualAuthentication())
		}

		nti, err := NewNegTokenInitKRB5(cl, tkt, key, opts...)
		require.NoError(t, err)

		mt, ok := nti.mechToken.(*KRB5Token)
		require.True(t, ok)
		assert.Equal(t, mutual, types.IsFlagSet(&mt.APReq.APOptions, flags.APOptionMutualRequired),
			"MUTUAL-REQUIRED with MutualAuthentication() given: %v", mutual)
	}
}

func TestSPNEGOClientSequenceDetection(t *testing.T) {
	t.Parallel()

	imp, _ := impersonation(t)
	requested := func(opts ...KRB5TokenOption) uint32 {
		t.Helper()

		init := SPNEGOClient(kdclessClient(t), impersonationSPN, opts...)
		token := initToken(t, init)

		var mt KRB5Token

		require.NoError(t, mt.Unmarshal(token.NegTokenInit.MechTokenBytes))
		require.NoError(t, mt.APReq.DecryptAuthenticator(imp.SessionKey))

		var checksum gssapi.AuthenticatorChecksum

		require.NoError(t, checksum.Unmarshal(mt.APReq.Authenticator.Cksum.Checksum))

		return checksum.Flags
	}

	const base uint32 = gssapi.ContextFlagInteg | gssapi.ContextFlagConf | gssapi.ContextFlagMutual

	assert.Equal(t, base, requested(OnBehalfOf(imp), MutualAuthentication()))
	assert.Equal(t, base|gssapi.ContextFlagReplay|gssapi.ContextFlagSequence,
		requested(OnBehalfOf(imp), MutualAuthentication(), SequenceDetection()))
}

func TestNewKRB5TokenAPREQShouldNotModifyTheCallersFlagsForSequenceDetection(t *testing.T) {
	t.Parallel()

	backing := []int{gssapi.ContextFlagInteg, 0, 0}
	mutualMarkers(t, backing[:1], nil, SequenceDetection())

	assert.Equal(t, []int{gssapi.ContextFlagInteg, 0, 0}, backing)
}

func TestMutualFlaggedShouldTestTheBit(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		have     []int
		expected bool
	}{
		{name: "ShouldDetectTheFlagOnItsOwn", have: []int{gssapi.ContextFlagMutual}, expected: true},
		{name: "ShouldDetectTheFlagCombinedIntoOneElement", have: []int{gssapi.ContextFlagInteg | gssapi.ContextFlagMutual}, expected: true},
		{name: "ShouldNotDetectOtherFlagsCombined", have: []int{gssapi.ContextFlagInteg | gssapi.ContextFlagConf}, expected: false},
		{name: "ShouldNotDetectAnythingInNoFlags", have: nil, expected: false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.expected, mutualFlagged(tc.have))
		})
	}
}

func TestMutualRequiredShouldCompareThePosition(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		have     []int
		expected bool
	}{
		{name: "ShouldDetectTheOptionAlongsideAnother", have: []int{flags.APOptionUseSessionKey, flags.APOptionMutualRequired}, expected: true},
		{name: "ShouldNotDetectAnotherOption", have: []int{flags.APOptionUseSessionKey}, expected: false},
		{name: "ShouldNotDetectAnythingInNoOptions", have: nil, expected: false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.expected, mutualRequired(tc.have))
		})
	}
}

func TestNewKRB5TokenOptionsShouldDefaultToNoMutualAuthentication(t *testing.T) {
	t.Parallel()

	assert.False(t, newKRB5TokenOptions().mutual)
	assert.True(t, newKRB5TokenOptions(MutualAuthentication()).mutual)
}

func TestNewKRB5TokenOptionsShouldDefaultToNoChannelBinding(t *testing.T) {
	t.Parallel()

	assert.Nil(t, newKRB5TokenOptions().channelBinding)
}

func TestChannelBindingOptionShouldSetTheBinding(t *testing.T) {
	t.Parallel()

	cb := &gssapi.ChannelBinding{ApplicationData: []byte("tls-exporter:test")}

	assert.Same(t, cb, newKRB5TokenOptions(ChannelBinding(cb)).channelBinding)
}

// TestKRB5TokenVerifyShouldReportChannelBindingFailuresAsBadBindings asserts the GSS-API major status an acceptor
// reports for each outcome. RFC 2743 Section 2.2.2 gives channel binding failures their own status,
// GSS_S_BAD_BINDINGS, so that an initiator can tell "your credential is fine but you are on the wrong channel" from
// "your token is malformed". Collapsing both onto GSS_S_DEFECTIVE_TOKEN loses exactly the signal that distinguishes
// a misconfigured proxy from an attacker relaying a captured token onto another channel.
func TestKRB5TokenVerifyShouldReportChannelBindingFailuresAsBadBindings(t *testing.T) {
	t.Parallel()

	sname := types.PrincipalName{
		NameType:   nametype.KRB_NT_PRINCIPAL,
		NameString: []string{"HTTP", "host.test.gokrb5"},
	}

	b, err := hex.DecodeString(fixture.Read(t, "../test/fixtures/gokrb5/http.keytab.hex"))
	require.NoError(t, err)

	kt := keytab.New()
	require.NoError(t, kt.Unmarshal(b))

	sent := &gssapi.ChannelBinding{ApplicationData: []byte("tls-server-end-point:sent")}
	required := &gssapi.ChannelBinding{ApplicationData: []byte("tls-server-end-point:want")}

	newToken := func(t *testing.T, cb *gssapi.ChannelBinding, start, end time.Time) *KRB5Token {
		t.Helper()

		cl := getClient(t)
		st := time.Now().UTC()

		tkt, sessionKey, err := messages.NewTicket(cl.Credentials.CName(), cl.Credentials.Domain(),
			sname, "TEST.GOKRB5", types.NewKrbFlags(), kt, 18, 1,
			st, start, end, st.Add(48*time.Hour),
		)
		require.NoError(t, err)

		auth, err := types.NewAuthenticator(cl.Credentials.Domain(), cl.Credentials.CName())
		require.NoError(t, err)
		require.NoError(t, auth.GenerateSeqNumberAndSubKey(18, 32))

		chksum, err := newAuthenticatorChksum(nil, cb, nil)
		require.NoError(t, err)

		auth.Cksum = types.Checksum{CksumType: chksumtype.GSSAPI, Checksum: chksum}

		apreq, err := messages.NewAPReq(tkt, sessionKey, auth)
		require.NoError(t, err)

		tb, err := hex.DecodeString(TOK_ID_KRB_AP_REQ)
		require.NoError(t, err)

		return &KRB5Token{
			tokID:    tb,
			APReq:    apreq,
			settings: service.NewSettings(kt, service.RequireChannelBinding(required)),
		}
	}

	testCases := []struct {
		name            string
		have            *gssapi.ChannelBinding
		start           time.Duration
		end             time.Duration
		expected        bool
		expectedCode    int
		expectedMessage string
	}{
		{name: "MismatchedBinding", have: sent, end: 24 * time.Hour, expectedCode: gssapi.StatusBadBindings, expectedMessage: "channel binding mismatch"},
		{name: "NoBindingSent", have: nil, end: 24 * time.Hour, expectedCode: gssapi.StatusBadBindings, expectedMessage: "channel binding mismatch"},
		{name: "MatchingBinding", have: required, end: 24 * time.Hour, expected: true, expectedCode: gssapi.StatusComplete},
		{name: "ExpiredTicketWithMatchingBinding", have: required, start: -24 * time.Hour, end: -23 * time.Hour, expectedCode: gssapi.StatusDefectiveToken},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			now := time.Now().UTC()

			ok, status := newToken(t, tc.have, now.Add(tc.start), now.Add(tc.end)).Verify()
			assert.Equal(t, tc.expected, ok)
			assert.Equal(t, tc.expectedCode, status.Code)
			assert.Contains(t, status.Message, tc.expectedMessage)
		})
	}
}

// TestKrb5TokenAuthenticatorShouldAdvertiseCBTWhenBound asserts MS-KILE Section 3.2.5.2: a client supplying
// channel bindings also sends AD-AUTH-DATA-AP-OPTIONS with KERB_AP_OPTIONS_CBT in the first AD-IF-RELEVANT
// element. That advertisement, not the Bnd field, is what a Windows acceptor with ApplicationRequiresCBT uses to
// tell a binding-capable client from one predating the feature.
func TestKrb5TokenAuthenticatorShouldAdvertiseCBTWhenBound(t *testing.T) {
	t.Parallel()

	cl := getClient(t)
	cb := &gssapi.ChannelBinding{ApplicationData: []byte("tls-server-end-point:test")}

	bound, err := krb5TokenAuthenticator(cl, cl.Credentials.Domain(), cl.Credentials.CName(), messages.Ticket{}, types.EncryptionKey{},
		[]int{gssapi.ContextFlagInteg}, cb)
	require.NoError(t, err)

	assert.True(t, types.ADAPOptionsFromAuthorizationData(bound.AuthorizationData).Has(types.ADAPOptionsCBT))

	unbound, err := krb5TokenAuthenticator(cl, cl.Credentials.Domain(), cl.Credentials.CName(), messages.Ticket{}, types.EncryptionKey{},
		[]int{gssapi.ContextFlagInteg}, nil)
	require.NoError(t, err)

	assert.Empty(t, unbound.AuthorizationData)
}

func TestKRB5TokenUnmarshalAcceptsTheMechanismsSPNEGONegotiates(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name string
		oid  asn1.ObjectIdentifier
	}{
		{"KRB5", gssapi.OIDKRB5.OID()},
		{"MSLegacyKRB5", gssapi.OIDMSLegacyKRB5.OID()},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var mt KRB5Token

			require.NoError(t, mt.Unmarshal(krb5TokenWithOID(t, tc.oid)))

			assert.True(t, mt.IsAPReq())
			assert.Equal(t, tc.oid, mt.OID)

			mb, err := mt.Marshal()
			require.NoError(t, err)
			assert.Equal(t, krb5TokenWithOID(t, tc.oid), mb)
		})
	}
}

func TestKRB5TokenUnmarshalRejectsAnUnrelatedMechanism(t *testing.T) {
	t.Parallel()

	var mt KRB5Token

	assert.Error(t, mt.Unmarshal(krb5TokenWithOID(t, gssapi.OIDGSSIAKerb.OID())))
}

// A KRB_ERROR is the peer reporting that it could not authenticate the exchange. It is never an authentication, so
// Verify must not report one: RFC 2743 Section 2.2.1 has an acceptor establish a context only on GSS_S_COMPLETE.
func TestKRB5TokenVerifyShouldNotAuthenticateAKRBError(t *testing.T) {
	t.Parallel()

	var mt KRB5Token

	require.NoError(t, mt.Unmarshal(krbErrorMechToken(t)))
	require.True(t, mt.IsKRBError(), "the token under test must be a KRB_ERROR")

	ok, status := mt.Verify()

	assert.False(t, ok, "a KRB_ERROR reports that authentication failed, so it cannot authenticate anyone")
	assert.Equal(t, gssapi.StatusUnavailable, status.Code,
		"the status still distinguishes a KRB_ERROR from a defective token")
}

func TestAcceptSecContextShouldNotAuthenticateAKRBError(t *testing.T) {
	t.Parallel()

	nt := NegTokenInit{
		MechTypes:      []asn1.ObjectIdentifier{gssapi.OIDKRB5.OID()},
		MechTokenBytes: krbErrorMechToken(t),
	}

	ntb, err := nt.Marshal()
	require.NoError(t, err)

	spOID, err := asn1.Marshal(gssapi.OIDSPNEGO.OID(),
		asn1.WithMarshalSlicePreserveTypes(true), asn1.WithMarshalSliceAllowStrings(true))
	require.NoError(t, err)

	var st SPNEGOToken

	require.NoError(t, st.Unmarshal(asn1tools.AddASNAppTag(append(spOID, ntb...), 0)))

	authed, ctx, status := SPNEGOService(keytab.New()).AcceptSecContext(&st)

	assert.False(t, authed, "a token carrying only a KRB_ERROR must not report an authenticated context")
	assert.Nil(t, ctx, "and it establishes no context to carry an identity")
	assert.NotEqual(t, gssapi.StatusComplete, status.Code)
}

func ccacheClient(t *testing.T, forwardable bool) *client.Client {
	t.Helper()

	b, err := hex.DecodeString(fixture.Read(t, "../test/fixtures/gokrb5/ccache.hex"))
	require.NoError(t, err)

	cc := new(credentials.CCache)
	require.NoError(t, cc.Unmarshal(b))

	spn := types.PrincipalName{NameType: nametype.KRB_NT_SRV_INST, NameString: []string{"krbtgt", "TEST.GOKRB5"}}

	tgt, ok := cc.GetEntry(spn)
	require.True(t, ok, "the ccache test vector must contain a TGT")
	require.True(t, types.IsFlagSet(&tgt.TicketFlags, flags.Forwardable),
		"the ccache test vector's TGT must be forwardable for this fixture to control the flag")

	if !forwardable {
		types.UnsetFlag(&tgt.TicketFlags, flags.Forwardable)
	}

	offset := time.Now().UTC().Add(-1 * time.Hour).Sub(tgt.AuthTime)

	for _, cred := range cc.Credentials {
		cred.AuthTime = cred.AuthTime.Add(offset)
		cred.StartTime = cred.StartTime.Add(offset)
		cred.EndTime = cred.EndTime.Add(offset)
		cred.RenewTill = cred.RenewTill.Add(offset)
	}

	c, err := config.NewFromString(fixture.Read(t, "../test/fixtures/gokrb5/krb5.conf"))
	require.NoError(t, err)

	var cleared bool

	for i := range c.Realms {
		if c.Realms[i].Realm == "TEST.GOKRB5" {
			c.Realms[i].KDC = nil
			cleared = true

			break
		}
	}

	require.True(t, cleared, "test fixture must clear the KDC list of the realm it authenticates against")

	cl, err := client.NewFromCCache(cc, c)
	require.NoError(t, err)

	return cl
}

func mutualMarkers(t *testing.T, flagsGSSAPI, optionsAP []int, opts ...KRB5TokenOption) (flagged, required bool) {
	t.Helper()

	cl := ccacheClient(t, true)

	var tkt messages.Ticket

	b, err := hex.DecodeString(fixture.ASN1(t, "ticket"))
	require.NoError(t, err)
	require.NoError(t, tkt.Unmarshal(b))

	key := types.EncryptionKey{KeyType: 18, KeyValue: make([]byte, 32)}

	mt, err := NewKRB5TokenAPREQ(cl, tkt, key, flagsGSSAPI, optionsAP, opts...)
	require.NoError(t, err)

	require.NoError(t, mt.APReq.DecryptAuthenticator(key))

	var chksum gssapi.AuthenticatorChecksum

	require.NoError(t, chksum.Unmarshal(mt.APReq.Authenticator.Cksum.Checksum))

	return chksum.Flags&gssapi.ContextFlagMutual != 0, types.IsFlagSet(&mt.APReq.APOptions, flags.APOptionMutualRequired)
}

func krb5TokenWithOID(t *testing.T, oid asn1.ObjectIdentifier) []byte {
	t.Helper()

	b, err := hex.DecodeString(KRB5TokenHex)
	require.NoError(t, err)

	var original asn1.ObjectIdentifier

	rest, err := asn1.UnmarshalWithParams(b, &original, "application,explicit,tag:0")
	require.NoError(t, err)

	ob, err := asn1.Marshal(oid, asn1.WithMarshalSlicePreserveTypes(true), asn1.WithMarshalSliceAllowStrings(true))
	require.NoError(t, err)

	return asn1tools.AddASNAppTag(append(ob, rest...), 0)
}

func krbErrorMechToken(t *testing.T) []byte {
	t.Helper()

	kerr := messages.NewKRBError(
		types.PrincipalName{NameType: nametype.KRB_NT_PRINCIPAL, NameString: []string{"HTTP", "host.test.gokrb5"}},
		"TEST.GOKRB5", errorcode.KDC_ERR_PREAUTH_FAILED, "nothing to see here")

	eb, err := kerr.Marshal()
	require.NoError(t, err)

	oid, err := asn1.Marshal(gssapi.OIDKRB5.OID(),
		asn1.WithMarshalSlicePreserveTypes(true), asn1.WithMarshalSliceAllowStrings(true))
	require.NoError(t, err)

	tokID, err := hex.DecodeString(TOK_ID_KRB_ERROR)
	require.NoError(t, err)

	b := append(append(append([]byte{}, oid...), tokID...), eb...)

	return asn1tools.AddASNAppTag(b, 0)
}
