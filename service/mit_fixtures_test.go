// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/credentials"
	"github.com/go-krb5/krb5/gssapi"
	"github.com/go-krb5/krb5/keytab"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
)

func TestMITAPREQShouldVerifyWithoutAClientAddress(t *testing.T) {
	t.Parallel()

	f := loadMITServiceFixture(t)

	for _, c := range f.Contexts {
		if c.SPNEGO {
			continue
		}

		t.Run(c.Name, func(t *testing.T) {
			t.Parallel()

			kt := f.keytab(t)
			seen := f.decryptedAPReq(t, kt, c)
			apreq := f.apReq(t, c)

			ok, err := apreq.Verify(kt, mitClockSkew(seen), types.HostAddress{}, nil, messages.IgnoreTicketAddressesWithoutClientAddress())
			require.NoError(t, err)
			assert.True(t, ok)
		})
	}
}

func TestMITAPREQShouldBeAcceptedWithItsPAC(t *testing.T) {
	t.Parallel()

	f := loadMITServiceFixture(t)

	for _, c := range f.Contexts {
		if c.SPNEGO {
			continue
		}

		t.Run(c.Name, func(t *testing.T) {
			t.Parallel()

			kt := f.keytab(t)
			seen := f.decryptedAPReq(t, kt, c)

			opts := []func(*Settings){MaxClockSkew(mitClockSkew(seen)), AcceptPACWithoutLogonInfo(true)}
			if len(seen.Ticket.DecryptedEncPart.CAddr) > 0 {
				opts = append(opts, ClientAddress(seen.Ticket.DecryptedEncPart.CAddr[0]))
			}

			if c.Bindings != nil {
				opts = append(opts, RequireChannelBinding(&gssapi.ChannelBinding{ApplicationData: mustHex(t, *c.Bindings)}))
			}

			apreq := f.apReq(t, c)
			settings := NewSettings(kt, opts...)

			t.Cleanup(func() { forgetPresentation(seen, settings) })

			ok, creds, err := VerifyAPREQ(apreq, settings)
			require.NoError(t, err)
			require.True(t, ok)
			require.NotNil(t, creds)

			assert.Equal(t, c.Client, creds.CName().PrincipalNameString()+"@"+creds.Realm())

			_, delegated := creds.DelegatedCredentials()
			assert.Equal(t, c.Delegated, delegated)
		})
	}
}

// MS-PAC Section 2.4.
func TestPACCredentialsShouldFollowTheSettings(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		have     []func(*Settings)
		expected string
	}{
		{name: "Default", expected: "does not contain a KerbValidationInfo"},
		{name: "WithoutLogonInfo", have: []func(*Settings){AcceptPACWithoutLogonInfo(true)}},
		{name: "NotDecoded", have: []func(*Settings){DecodePAC(false)}},
	}

	f := loadMITServiceFixture(t)

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			kt := f.keytab(t)
			tkt := f.decryptedAPReq(t, kt, f.Contexts[0]).Ticket

			err := setPACCredentials(&tkt, credentials.New("user", "TEST.GOKRB5"), NewSettings(kt, tc.have...))
			if tc.expected != "" {
				assert.ErrorContains(t, err, tc.expected)

				return
			}

			assert.NoError(t, err)
		})
	}
}

type mitServiceFixture struct {
	ServiceKeytab string              `json:"service_keytab"`
	Contexts      []mitServiceContext `json:"contexts"`
}

type mitServiceContext struct {
	Name      string          `json:"name"`
	SPNEGO    bool            `json:"spnego"`
	Bindings  *string         `json:"bindings"`
	Legs      []mitServiceLeg `json:"legs"`
	Client    string          `json:"client"`
	Delegated bool            `json:"delegated"`
}

type mitServiceLeg struct {
	From  string `json:"from"`
	Token string `json:"token"`
}

func loadMITServiceFixture(t *testing.T) *mitServiceFixture {
	t.Helper()

	b, err := os.ReadFile("../test/fixtures/mit/contexts.json")
	require.NoError(t, err)

	var f mitServiceFixture

	require.NoError(t, json.Unmarshal(b, &f))
	require.NotEmpty(t, f.Contexts)

	return &f
}

func (f *mitServiceFixture) keytab(t *testing.T) *keytab.Keytab {
	t.Helper()

	b, err := base64.StdEncoding.DecodeString(f.ServiceKeytab)
	require.NoError(t, err)

	kt := keytab.New()

	require.NoError(t, kt.Unmarshal(b))

	return kt
}

func (f *mitServiceFixture) apReq(t *testing.T, c mitServiceContext) *messages.APReq {
	t.Helper()

	require.NotEmpty(t, c.Legs)
	require.Equal(t, "initiator", c.Legs[0].From)

	var oid asn1.ObjectIdentifier

	rest, err := asn1.UnmarshalWithParams(mustHex(t, c.Legs[0].Token), &oid, fmt.Sprintf("application,explicit,tag:%v", 0))
	require.NoError(t, err)
	require.True(t, oid.Equal(gssapi.OIDKRB5.OID()))
	require.Greater(t, len(rest), 2)
	require.Equal(t, []byte{1, 0}, rest[:2])

	var apreq messages.APReq

	require.NoError(t, apreq.Unmarshal(rest[2:]))

	return &apreq
}

func (f *mitServiceFixture) decryptedAPReq(t *testing.T, kt *keytab.Keytab, c mitServiceContext) *messages.APReq {
	t.Helper()

	apreq := f.apReq(t, c)

	require.NoError(t, apreq.Ticket.DecryptEncPart(kt, nil))
	require.NoError(t, apreq.DecryptAuthenticator(apreq.Ticket.DecryptedEncPart.Key))

	return apreq
}

func forgetPresentation(apreq *messages.APReq, s *Settings) {
	sname, srealm := replayCacheService(&apreq.Ticket, s)
	a := apreq.Authenticator

	rc := GetReplayCache(s.MaxClockSkew())

	rc.mux.Lock()
	defer rc.mux.Unlock()

	ce, ok := rc.getClientEntries(a.CName, a.CRealm)
	if !ok {
		return
	}

	delete(ce.replayMap, newReplayKey(sname, srealm, a))
	delete(ce.replayMap, newAnyServiceKey(a))

	if len(ce.replayMap) == 0 {
		delete(rc.entries, clientKey(a.CName, a.CRealm))
	}
}

func mitClockSkew(apreq *messages.APReq) time.Duration {
	return time.Since(apreq.Authenticator.CTime) + time.Hour
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()

	b, err := hex.DecodeString(s)
	require.NoError(t, err)

	return b
}
