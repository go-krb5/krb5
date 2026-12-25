// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package spnego

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/credentials"
	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/gssapi"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/keytab"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/service"
	"github.com/go-krb5/krb5/types"
)

const mitChecksumFlags = gssapi.ContextFlagDeleg | gssapi.ContextFlagMutual | gssapi.ContextFlagReplay |
	gssapi.ContextFlagSequence | gssapi.ContextFlagConf | gssapi.ContextFlagInteg

func TestMITInitiatorContextsShouldBeAccepted(t *testing.T) {
	t.Parallel()

	f := loadMITContexts(t)

	for _, c := range f.Contexts {
		t.Run(c.Name, func(t *testing.T) {
			t.Parallel()

			kt := f.keytab(t)
			seen := c.decryptedAPReq(t, kt)

			s := SPNEGOService(kt, c.acceptorSettings(t, seen, c.bindings(t))...)
			st := mitNegotiationToken(t, s, c.initiatorToken(t))

			ok, ctx, status := s.AcceptSecContext(st)
			require.Equal(t, gssapi.StatusComplete, status.Code, status.Message)
			require.True(t, ok)
			require.NotNil(t, ctx)

			creds, isCreds := ctx.Value(CTXKey).(*credentials.Credentials)
			require.True(t, isCreds)

			assert.True(t, creds.Authenticated())
			assert.Equal(t, c.Client, creds.CName().PrincipalNameString()+"@"+creds.Realm())

			mt := st.verifiedMechToken()
			require.NotNil(t, mt)

			assert.Equal(t, c.AcceptorFlags&gssapi.ContextFlagMutual != 0, mutualRequested(mt))
			assert.Nil(t, s.MechListMIC())

			assertMITDelegation(t, f, c, creds)
			assertMITReply(t, c, s, st)
		})
	}
}

func TestMITInitiatorChecksumFlagsShouldMatchMITsAcceptor(t *testing.T) {
	t.Parallel()

	f := loadMITContexts(t)

	for _, c := range f.Contexts {
		t.Run(c.Name, func(t *testing.T) {
			t.Parallel()

			seen := c.decryptedAPReq(t, f.keytab(t))

			var ck gssapi.AuthenticatorChecksum

			require.NoError(t, ck.Unmarshal(seen.Authenticator.Cksum.Checksum))

			assert.Equal(t, c.AcceptorFlags&mitChecksumFlags, ck.Flags&mitChecksumFlags)
			assert.Equal(t, c.AcceptorFlags&gssapi.ContextFlagMutual != 0, ck.Mutual())
			assert.Equal(t, c.Delegated, ck.Delegated())

			if c.Bindings != nil {
				assert.Equal(t, (&gssapi.ChannelBinding{ApplicationData: mitHex(t, *c.Bindings)}).Bnd(), ck.Bnd)
			} else {
				assert.Equal(t, [16]byte{}, ck.Bnd)
			}
		})
	}
}

func TestMITChannelBindingsShouldBeRefusedWhenTheyDiffer(t *testing.T) {
	t.Parallel()

	f := loadMITContexts(t)

	for _, c := range f.Contexts {
		if c.Bindings == nil {
			continue
		}

		t.Run(c.Name, func(t *testing.T) {
			t.Parallel()

			kt := f.keytab(t)
			seen := c.decryptedAPReq(t, kt)
			other := &gssapi.ChannelBinding{ApplicationData: append(mitHex(t, *c.Bindings), '!')}

			s := SPNEGOService(kt, c.acceptorSettings(t, seen, other)...)
			st := mitNegotiationToken(t, s, c.initiatorToken(t))

			ok, _, status := s.AcceptSecContext(st)
			assert.False(t, ok)
			assert.Equal(t, gssapi.StatusBadBindings, status.Code, status.Message)
		})
	}
}

func TestMITMutualAPRepShouldMatchMITsAPRep(t *testing.T) {
	t.Parallel()

	f := loadMITContexts(t)

	for _, c := range f.Contexts {
		if c.AcceptorFlags&gssapi.ContextFlagMutual == 0 {
			continue
		}

		t.Run(c.Name, func(t *testing.T) {
			t.Parallel()

			kt := f.keytab(t)
			seen := c.decryptedAPReq(t, kt)
			key := seen.Ticket.DecryptedEncPart.Key

			mit := c.acceptorToken(t)
			require.NotNil(t, mit)

			if c.SPNEGO {
				var resp NegTokenResp

				require.NoError(t, resp.Unmarshal(mit))

				mit = resp.ResponseToken
			}

			mt := new(KRB5Token)

			require.NoError(t, mt.Unmarshal(mitMechToken(t, c.initiatorToken(t))))

			mt.APReq = *seen
			mt.settings = service.NewSettings(kt, service.AssertAcceptorSubkey(true))

			ours, err := mt.APRepToken()
			require.NoError(t, err)

			mitEnc := mitEncAPRepPart(t, mit, key)
			ourEnc := mitEncAPRepPart(t, ours, key)

			assert.True(t, mitEnc.CTime.Equal(ourEnc.CTime))
			assert.Equal(t, mitEnc.Cusec, ourEnc.Cusec)
			assert.True(t, seen.Authenticator.CTime.Equal(ourEnc.CTime))
			assert.Equal(t, seen.Authenticator.Cusec, ourEnc.Cusec)
			assert.Equal(t, mitEnc.SequenceNumber != 0, ourEnc.SequenceNumber != 0)
			assert.Equal(t, len(mitEnc.Subkey.KeyValue) > 0, len(ourEnc.Subkey.KeyValue) > 0)
			assert.Equal(t, mitEnc.Subkey.KeyType, ourEnc.Subkey.KeyType)
			assert.Len(t, ourEnc.Subkey.KeyValue, len(mitEnc.Subkey.KeyValue))
		})
	}
}

type mitContexts struct {
	Realm         string       `json:"realm"`
	ServiceKeytab string       `json:"service_keytab"`
	Contexts      []mitContext `json:"contexts"`
}

type mitContext struct {
	Name          string   `json:"name"`
	Flags         uint32   `json:"flags"`
	SPNEGO        bool     `json:"spnego"`
	Bindings      *string  `json:"bindings"`
	Legs          []mitLeg `json:"legs"`
	Client        string   `json:"client"`
	AcceptorFlags uint32   `json:"acceptor_flags"`
	Delegated     bool     `json:"delegated"`
}

type mitLeg struct {
	From  string `json:"from"`
	Token string `json:"token"`
}

func loadMITContexts(t *testing.T) *mitContexts {
	t.Helper()

	b, err := os.ReadFile("../test/testdata/mit/contexts.json")
	require.NoError(t, err)

	var f mitContexts

	require.NoError(t, json.Unmarshal(b, &f))
	require.NotEmpty(t, f.Contexts)

	return &f
}

func (f *mitContexts) keytab(t *testing.T) *keytab.Keytab {
	t.Helper()

	b, err := base64.StdEncoding.DecodeString(f.ServiceKeytab)
	require.NoError(t, err)

	kt := keytab.New()

	require.NoError(t, kt.Unmarshal(b))

	return kt
}

func (c mitContext) initiatorToken(t *testing.T) []byte {
	t.Helper()

	require.NotEmpty(t, c.Legs)
	require.Equal(t, "initiator", c.Legs[0].From)

	return mitHex(t, c.Legs[0].Token)
}

func (c mitContext) acceptorToken(t *testing.T) []byte {
	t.Helper()

	for _, l := range c.Legs {
		if l.From == "acceptor" {
			return mitHex(t, l.Token)
		}
	}

	return nil
}

func (c mitContext) bindings(t *testing.T) *gssapi.ChannelBinding {
	t.Helper()

	if c.Bindings == nil {
		return nil
	}

	return &gssapi.ChannelBinding{ApplicationData: mitHex(t, *c.Bindings)}
}

func (c mitContext) decryptedAPReq(t *testing.T, kt *keytab.Keytab) *messages.APReq {
	t.Helper()

	var mt KRB5Token

	require.NoError(t, mt.Unmarshal(mitMechToken(t, c.initiatorToken(t))))
	require.True(t, mt.IsAPReq())

	require.NoError(t, mt.APReq.Ticket.DecryptEncPart(kt, nil))
	require.NoError(t, mt.APReq.DecryptAuthenticator(mt.APReq.Ticket.DecryptedEncPart.Key))

	return &mt.APReq
}

func (c mitContext) acceptorSettings(t *testing.T, seen *messages.APReq, cb *gssapi.ChannelBinding) []func(*service.Settings) {
	t.Helper()

	opts := []func(*service.Settings){
		service.MaxClockSkew(time.Since(seen.Authenticator.CTime) + time.Hour),
		service.DecodePAC(false),
		service.AssertAcceptorSubkey(true),
	}

	if len(seen.Ticket.DecryptedEncPart.CAddr) > 0 {
		opts = append(opts, service.ClientAddress(seen.Ticket.DecryptedEncPart.CAddr[0]))
	}

	if cb != nil {
		opts = append(opts, service.RequireChannelBinding(cb))
	}

	return opts
}

func mitMechToken(t *testing.T, tok []byte) []byte {
	t.Helper()

	var st SPNEGOToken

	if err := st.Unmarshal(tok); err != nil {
		return tok
	}

	require.True(t, st.Init)

	return st.NegTokenInit.MechTokenBytes
}

func mitNegotiationToken(t *testing.T, s *SPNEGO, tok []byte) *SPNEGOToken {
	t.Helper()

	r := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
	r.Header.Set(HTTPHeaderAuthRequest, HTTPHeaderAuthResponseValueKey+" "+base64.StdEncoding.EncodeToString(tok))

	st, err := getAuthorizationNegotiationHeaderAsSPNEGOToken(s, r, httptest.NewRecorder())
	require.NoError(t, err)
	require.NotNil(t, st)

	return st
}

func negotiateHeaderToken(t *testing.T, header string) []byte {
	t.Helper()

	if header == "" {
		return nil
	}

	v, ok := strings.CutPrefix(header, HTTPHeaderAuthResponseValueKey)
	require.True(t, ok)

	v = strings.TrimSpace(v)
	if v == "" {
		return nil
	}

	b, err := base64.StdEncoding.DecodeString(v)
	require.NoError(t, err)

	return b
}

func assertMITReply(t *testing.T, c mitContext, s *SPNEGO, st *SPNEGOToken) {
	t.Helper()

	header, err := spnegoAcceptCompletedHeader(s, st)
	require.NoError(t, err)

	ours := negotiateHeaderToken(t, header)
	mit := c.acceptorToken(t)

	if c.SPNEGO {
		resp, err := st.ResponseToken()
		require.NoError(t, err)

		assertMITNegTokenResp(t, mit, resp)
		assertMITNegTokenResp(t, mit, ours)

		return
	}

	if mit == nil {
		assert.Empty(t, ours)

		return
	}

	var rep KRB5Token

	require.NoError(t, rep.Unmarshal(ours))
	assert.True(t, rep.IsAPRep())
}

func assertMITNegTokenResp(t *testing.T, mit, ours []byte) {
	t.Helper()

	var want, got NegTokenResp

	require.NoError(t, want.Unmarshal(mit))
	require.NoError(t, got.Unmarshal(ours))

	assert.Equal(t, want.State(), got.State())
	assert.True(t, want.SupportedMech.Equal(got.SupportedMech))
	assert.Equal(t, len(want.MechListMIC) > 0, len(got.MechListMIC) > 0)
	require.Equal(t, len(want.ResponseToken) > 0, len(got.ResponseToken) > 0)

	if len(want.ResponseToken) == 0 {
		return
	}

	var wantRep, gotRep KRB5Token

	require.NoError(t, wantRep.Unmarshal(want.ResponseToken))
	require.NoError(t, gotRep.Unmarshal(got.ResponseToken))

	assert.Equal(t, wantRep.IsAPRep(), gotRep.IsAPRep())
	assert.True(t, wantRep.OID.Equal(gotRep.OID))
}

func assertMITDelegation(t *testing.T, f *mitContexts, c mitContext, creds *credentials.Credentials) {
	t.Helper()

	cc, delegated := creds.DelegatedCredentials()

	assert.Equal(t, c.Delegated, delegated)
	assert.Equal(t, c.AcceptorFlags&gssapi.ContextFlagDeleg != 0, delegated)

	if !delegated {
		return
	}

	require.NotNil(t, cc)
	assert.Equal(t, c.Client, cc.GetClientPrincipalName().PrincipalNameString()+"@"+cc.GetClientRealm())
	assert.True(t, cc.Contains(types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "krbtgt/"+f.Realm)))
}

func mitEncAPRepPart(t *testing.T, tok []byte, key types.EncryptionKey) messages.EncAPRepPart {
	t.Helper()

	var mt KRB5Token

	require.NoError(t, mt.Unmarshal(tok))
	require.True(t, mt.IsAPRep())

	plain, err := crypto.DecryptEncPart(mt.APRep.EncPart, key, keyusage.AP_REP_ENCPART)
	require.NoError(t, err)

	var enc messages.EncAPRepPart

	require.NoError(t, enc.Unmarshal(plain))

	return enc
}

func mitHex(t *testing.T, s string) []byte {
	t.Helper()

	b, err := hex.DecodeString(s)
	require.NoError(t, err)

	return b
}
