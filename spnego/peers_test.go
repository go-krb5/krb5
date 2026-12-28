// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package spnego

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/client"
	"github.com/go-krb5/krb5/gssapi"
	"github.com/go-krb5/krb5/iana/chksumtype"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/service"
	"github.com/go-krb5/krb5/types"
)

// RFC 4121 Section 4.1.1.
func TestAcceptorRequiresTheGSSAPIChecksum(t *testing.T) {
	complete := types.Checksum{CksumType: chksumtype.GSSAPI, Checksum: append([]byte{16}, make([]byte, gssapi.ChecksumMinLen-1)...)}

	testCases := []struct {
		name     string
		have     types.Checksum
		settings []func(*service.Settings)
		expected string
	}{
		{name: "Complete", have: complete},
		{name: "Missing", expected: "KRB_AP_ERR_INAPP_CKSUM"},
		{name: "AnotherType", have: types.Checksum{CksumType: chksumtype.HMAC_SHA1_96_AES256, Checksum: make([]byte, 24)}, expected: "KRB_AP_ERR_INAPP_CKSUM"},
		{name: "TooShort", have: types.Checksum{CksumType: chksumtype.GSSAPI, Checksum: make([]byte, 23)}, expected: "KRB_AP_ERR_INAPP_CKSUM"},
		{name: "MissingAccepted", settings: []func(*service.Settings){service.AcceptMissingGSSAPIChecksum(true)}},
		{
			name:     "MissingAcceptedButBindingRequired",
			settings: []func(*service.Settings){service.AcceptMissingGSSAPIChecksum(true), service.RequireChannelBindingSupport(true)},
			expected: "does not contain a GSSAPI checksum carrying channel bindings",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			token, settings := checksumToken(t, tc.have, tc.settings...)
			token.settings = settings

			ok, status := token.Verify()
			assert.Equal(t, tc.expected == "", ok)

			if tc.expected != "" {
				assert.ErrorContains(t, status, tc.expected)
				assert.Nil(t, token.Context())
			}
		})
	}
}

// RFC 4121 Section 4.1.
func TestAcceptorRequiresTheFraming(t *testing.T) {
	complete := types.Checksum{CksumType: chksumtype.GSSAPI, Checksum: append([]byte{16}, make([]byte, gssapi.ChecksumMinLen-1)...)}
	accept := []func(*service.Settings){service.AcceptUnframedAPReq(true)}

	testCases := []struct {
		name     string
		have     types.Checksum
		settings []func(*service.Settings)
		framed   bool
		cut      int
		expected string
	}{
		{name: "Framed", have: complete, framed: true},
		{name: "Unframed", have: complete, expected: "error unmarshalling KRB5Token OID"},
		{name: "FramedWhereUnframedIsAccepted", have: complete, settings: accept, framed: true},
		{name: "UnframedAccepted", have: complete, settings: accept},
		{name: "UnframedAcceptedWithoutAChecksum", settings: accept, expected: "KRB_AP_ERR_INAPP_CKSUM"},
		{name: "UnframedAcceptedButTruncated", have: complete, settings: accept, cut: 1, expected: "error unmarshalling KRB5Token OID"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			token, settings := checksumToken(t, tc.have, tc.settings...)

			b, err := token.APReq.Marshal()
			require.NoError(t, err)

			if tc.framed {
				b, err = token.Marshal()
				require.NoError(t, err)
			}

			init := NegTokenInit{MechTypes: []asn1.ObjectIdentifier{gssapi.OIDMSLegacyKRB5.OID()}, MechTokenBytes: b[:len(b)-tc.cut], settings: settings}

			ok, status := init.Verify()
			assert.Equal(t, tc.expected == "", ok)

			if tc.expected != "" {
				assert.ErrorContains(t, status, tc.expected)
			}
		})
	}
}

// RFC 4120 Section 3.2.4.
func TestAcceptorAnswersWithoutARequestWhenConfigured(t *testing.T) {
	testCases := []struct {
		name     string
		have     bool
		expected bool
	}{
		{name: "Default"},
		{name: "Configured", have: true, expected: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			mt, _ := verifiedAPREQ(t, mutualSessionKey(0x21), gssapi.ContextFlagInteg)
			mt.settings = service.NewSettings(nil, service.AnswerWithoutMutualRequest(tc.have))

			reply, err := (&SPNEGOToken{Init: true, NegTokenInit: NegTokenInit{mechToken: mt}}).ResponseToken()
			require.NoError(t, err)

			var resp NegTokenResp
			require.NoError(t, resp.Unmarshal(reply))
			assert.Equal(t, tc.expected, len(resp.ResponseToken) > 0)
		})
	}
}

// RFC 4121 Section 2.
func TestInitiatorSubkey(t *testing.T) {
	testCases := []struct {
		name     string
		have     []KRB5TokenOption
		expected bool
	}{
		{name: "Default"},
		{name: "Subkey", have: []KRB5TokenOption{InitiatorSubkey()}, expected: true},
		{name: "ForTheAPRep", have: []KRB5TokenOption{AcceptAPRepUnderSubkey()}, expected: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			key := mutualSessionKey(0x31)
			first, second := subkeyAPREQ(t, key, tc.have...), subkeyAPREQ(t, key, tc.have...)

			subkey := first.APReq.Authenticator.SubKey
			require.Equal(t, tc.expected, len(subkey.KeyValue) == len(key.KeyValue))

			if tc.expected {
				assert.Equal(t, key.KeyType, subkey.KeyType)
				assert.NotEqual(t, key.KeyValue, subkey.KeyValue)
				assert.NotEqual(t, subkey, second.APReq.Authenticator.SubKey)
			}

			s := SPNEGOClient(&client.Client{}, "HTTP/host.test.gokrb5", tc.have...)
			s.rememberExchange(key, NegTokenInit{mechToken: first})

			actual, acceptorSubkey, err := s.protocolKey()
			require.NoError(t, err)
			assert.False(t, acceptorSubkey)

			if tc.expected {
				assert.Equal(t, subkey, actual)
			} else {
				assert.Equal(t, key, actual)
			}
		})
	}
}

// RFC 4120 Section 3.2.5 and RFC 4121 Sections 2 and 4.1.
func TestVerifyMutualAcceptsOtherFormsOfTheAPRepWhenConfigured(t *testing.T) {
	key, stranger := mutualSessionKey(0x41), mutualSessionKey(0x42)

	testCases := []struct {
		name     string
		have     []KRB5TokenOption
		key      func(subkey types.EncryptionKey) types.EncryptionKey
		unframed bool
		expected string
	}{
		{name: "UnderTheSessionKey", have: []KRB5TokenOption{AcceptAPRepUnderSubkey()}, key: func(types.EncryptionKey) types.EncryptionKey { return key }},
		{name: "UnderTheSubkey", have: []KRB5TokenOption{AcceptAPRepUnderSubkey()}, key: func(subkey types.EncryptionKey) types.EncryptionKey { return subkey }},
		{name: "UnderTheSubkeyRefused", have: []KRB5TokenOption{InitiatorSubkey()}, key: func(subkey types.EncryptionKey) types.EncryptionKey { return subkey }, expected: "does not decrypt"},
		{name: "UnderAnotherKey", have: []KRB5TokenOption{AcceptAPRepUnderSubkey()}, key: func(types.EncryptionKey) types.EncryptionKey { return stranger }, expected: "does not decrypt"},
		{name: "Unframed", have: []KRB5TokenOption{AcceptUnframedAPRep()}, key: func(types.EncryptionKey) types.EncryptionKey { return key }, unframed: true},
		{name: "FramedWhereUnframedIsAccepted", have: []KRB5TokenOption{AcceptUnframedAPRep()}, key: func(types.EncryptionKey) types.EncryptionKey { return key }},
		{name: "UnframedRefused", key: func(types.EncryptionKey) types.EncryptionKey { return key }, unframed: true, expected: "not a NegTokenResp"},
		{name: "UnframedUnderAnotherKey", have: []KRB5TokenOption{AcceptUnframedAPRep()}, key: func(types.EncryptionKey) types.EncryptionKey { return stranger }, unframed: true, expected: "does not decrypt"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			mt := subkeyAPREQ(t, key, tc.have...)
			auth := mt.APReq.Authenticator

			s := SPNEGOClient(&client.Client{}, "HTTP/host.test.gokrb5", tc.have...)
			s.rememberExchange(key, NegTokenInit{mechToken: mt})

			reply := apRepReply(t, tc.key(auth.SubKey), auth, types.EncryptionKey{}, 0)

			if tc.unframed {
				var (
					resp NegTokenResp
					rep  KRB5Token
					err  error
				)

				require.NoError(t, resp.Unmarshal(reply))
				require.NoError(t, rep.Unmarshal(resp.ResponseToken))

				reply, err = rep.APRep.Marshal()
				require.NoError(t, err)
			}

			err := s.VerifyMutual(reply)
			if tc.expected != "" {
				assert.ErrorContains(t, err, tc.expected)
				assert.False(t, s.acceptorReplied)

				return
			}

			require.NoError(t, err)
			assert.True(t, s.acceptorReplied)
		})
	}
}

// RFC 4121 Section 4.2.2.
func TestVerifyMutualTakesOnlyAnotherSubkeyForTheAcceptors(t *testing.T) {
	key, other := mutualSessionKey(0x51), mutualSessionKey(0x52)

	testCases := []struct {
		name     string
		have     KRB5TokenOption
		echoed   bool
		expected bool
	}{
		{name: "Echoed", have: AcceptAPRepUnderSubkey(), echoed: true},
		{name: "EchoedWithoutTheOption", have: InitiatorSubkey(), echoed: true, expected: true},
		{name: "OfTheAcceptor", have: AcceptAPRepUnderSubkey(), expected: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			mt := subkeyAPREQ(t, key, tc.have)
			auth := mt.APReq.Authenticator

			s := SPNEGOClient(&client.Client{}, "HTTP/host.test.gokrb5", tc.have)
			s.rememberExchange(key, NegTokenInit{mechToken: mt})

			subkey := other
			if tc.echoed {
				subkey = auth.SubKey
			}

			require.NoError(t, s.VerifyMutual(apRepReply(t, key, auth, subkey, 0)))

			actual, acceptorSubkey, err := s.protocolKey()
			require.NoError(t, err)
			assert.Equal(t, tc.expected, acceptorSubkey)
			assert.Equal(t, subkey, actual)
		})
	}
}

// RFC 4120 Section 5.5.1.
func TestSecurityLayerSessionStartsFromTheConfiguredSequenceNumber(t *testing.T) {
	key := mutualSessionKey(0x61)

	testCases := []struct {
		name     string
		have     []KRB5TokenOption
		expected bool
	}{
		{name: "OfTheAPRep", expected: true},
		{name: "OfTheInitiator", have: []KRB5TokenOption{AcceptorSequenceFromInitiator()}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			mt := subkeyAPREQ(t, key, tc.have...)
			auth := mt.APReq.Authenticator

			s := SPNEGOClient(&client.Client{}, "HTTP/host.test.gokrb5", tc.have...)
			s.rememberExchange(key, NegTokenInit{mechToken: mt})
			require.NoError(t, s.VerifyMutual(apRepReply(t, key, auth, types.EncryptionKey{}, 0)))

			session, err := s.NewSecurityLayerSession(gssapi.SecurityLayerConfidentiality, 0)
			require.NoError(t, err)

			start := seqNum(auth.SeqNumber)
			if tc.expected {
				start = 0
			}

			assertSessionsInteroperate(t, session, acceptorSession(t, gssapi.SecurityLayerConfidentiality, key, false, start, seqNum(auth.SeqNumber)))
		})
	}
}

func checksumToken(t *testing.T, cksum types.Checksum, settings ...func(*service.Settings)) (*KRB5Token, *service.Settings) {
	t.Helper()

	kt := testKeytab(t)
	sname := types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "HTTP/host.test.gokrb5")
	cname := fixtureClient()

	auth, err := types.NewAuthenticator("TEST.GOKRB5", cname)
	require.NoError(t, err)

	now := auth.CTime

	tkt, key, err := messages.NewTicket(cname, "TEST.GOKRB5", sname, "TEST.GOKRB5", types.NewKrbFlags(), kt,
		etypeID.AES256_CTS_HMAC_SHA1_96, 1, now, now, now.Add(time.Hour), now.Add(2*time.Hour))
	require.NoError(t, err)

	auth.Cksum = cksum

	req, err := messages.NewAPReq(tkt, key, auth)
	require.NoError(t, err)

	return &KRB5Token{OID: gssapi.OIDKRB5.OID(), tokID: []byte{0x01, 0x00}, APReq: req}, service.NewSettings(kt, settings...)
}

func subkeyAPREQ(t *testing.T, key types.EncryptionKey, opts ...KRB5TokenOption) *KRB5Token {
	t.Helper()

	verified, _ := verifiedAPREQ(t, key)

	cl := client.NewWithPassword("hftsai", "TEST.GOKRB5", "password", nil)

	mt, err := NewKRB5TokenAPREQ(cl, verified.APReq.Ticket, key, []int{gssapi.ContextFlagMutual}, nil, opts...)
	require.NoError(t, err)

	return &mt
}
