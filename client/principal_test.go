// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/config"
	"github.com/go-krb5/krb5/iana/errorcode"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/iana/patype"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
)

// RFC 6806 Section 6.
func TestPrincipal(t *testing.T) {
	testCases := []struct {
		name         string
		have         string
		canonicalize bool
		expected     string
		err          string
	}{
		{name: "Unchanged", have: asUser, expected: asUser},
		{name: "UnchangedWithCanonicalize", have: asUser, canonicalize: true, expected: asUser},
		{name: "Canonicalized", have: "canonical", canonicalize: true, expected: "canonical"},
		{name: "ChangedWithoutCanonicalize", have: "canonical", expected: asUser, err: "CName in response does not match what was requested"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			kdc := newASKDC(t, func(_ int, req messages.ASReq) []byte {
				return renamedReply(t, asRepReply(t, req, kdcSalt), tc.have)
			})

			cl := asClient(t, kdc.addr)
			cl.Config.LibDefaults.Canonicalize = tc.canonicalize

			err := cl.Login()
			if tc.err == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.err)
			}

			cname, crealm := cl.Principal()
			assert.Equal(t, tc.expected, cname.PrincipalNameString())
			assert.Equal(t, asRealm, crealm)
			assert.Equal(t, asUser, cl.Credentials.UserName())
		})
	}
}

// RFC 6806 Section 7.
func TestPrincipalOfAnotherRealm(t *testing.T) {
	t.Parallel()

	const realm = "OTHER.GOKRB5"

	kdc := newASKDC(t, func(_ int, req messages.ASReq) []byte {
		if req.ReqBody.Realm == realm {
			return asRepReply(t, req, "")
		}

		kerr := messages.NewKRBError(req.ReqBody.SName, asRealm, errorcode.KDC_ERR_WRONG_REALM, "")
		kerr.CRealm = realm

		b, err := kerr.Marshal()
		require.NoError(t, err)

		return b
	})

	cl := asClient(t, kdc.addr)
	cl.Config.LibDefaults.Canonicalize = true
	cl.Config.Realms = append(cl.Config.Realms, config.Realm{Realm: realm, KDC: []string{kdc.addr}})

	require.NoError(t, cl.AffirmLogin())
	require.NoError(t, cl.AffirmLogin())

	assert.Len(t, kdc.seen(), 2)

	cname, crealm := cl.Principal()
	assert.Equal(t, asUser, cname.PrincipalNameString())
	assert.Equal(t, realm, crealm)

	_, _, err := cl.sessionTGT(realm)
	assert.NoError(t, err)
}

// RFC 6806 Section 6, for a realm that is asked for by another of its names.
func TestPrincipalOfTheRealmByAnotherName(t *testing.T) {
	const realm = "LONG.GOKRB5"

	testCases := []struct {
		name string
		have string
	}{
		{"CanonicalService", realm},
		{"RequestedService", asRealm},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			kdc := newASKDC(t, func(_ int, req messages.ASReq) []byte {
				req.ReqBody.Realm = realm
				req.ReqBody.SName = types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "krbtgt/"+tc.have)

				return asRepReply(t, req, "")
			})

			cl := asClient(t, kdc.addr)
			cl.Config.LibDefaults.Canonicalize = true
			cl.Config.Realms = append(cl.Config.Realms, config.Realm{Realm: realm, KDC: []string{kdc.addr}})

			// Without a login before, and without asking for a ticket to the realm by the name that was given.
			home, err := cl.home()
			require.NoError(t, err)
			assert.Equal(t, realm, home.realm)

			tgt, _, err := cl.sessionTGT(realm)
			require.NoError(t, err)
			assert.Equal(t, "krbtgt/"+tc.have, tgt.SName.PrincipalNameString())
			assert.Len(t, kdc.seen(), 1)
		})
	}
}

func TestLoginAsAnotherPrincipalShouldDropTheTicketsOfTheFirst(t *testing.T) {
	t.Parallel()

	kdc := newASKDC(t, func(n int, req messages.ASReq) []byte {
		return renamedReply(t, asRepReply(t, req, kdcSalt), []string{"first", "first", "second"}[n-1])
	})

	cl := asClient(t, kdc.addr)
	cl.Config.LibDefaults.Canonicalize = true

	require.NoError(t, cl.Login())

	cl.cache.Entries["HTTP/host"] = CacheEntry{SPN: "HTTP/host"}
	cl.sessions.Entries["ELSEWHERE.GOKRB5"] = &session{realm: "ELSEWHERE.GOKRB5"}

	require.NoError(t, cl.Login())
	assert.Contains(t, cl.cache.Entries, "HTTP/host")
	assert.Contains(t, cl.sessions.Entries, "ELSEWHERE.GOKRB5")

	require.NoError(t, cl.Login())
	assert.Empty(t, cl.cache.Entries)
	assert.NotContains(t, cl.sessions.Entries, "ELSEWHERE.GOKRB5")
	assert.Contains(t, cl.sessions.Entries, asRealm)
}

// RFC 4120 Section 5.2.7.3.
// RFC 3244 Section 2 has the realm of the target as optional, and doesn't say which one it then is.
func TestSetPasswdShouldNotGuessTheRealmOfTheTarget(t *testing.T) {
	const (
		realm   = "OTHER.GOKRB5"
		guessed = "the realm of the target has to be given"
	)

	testCases := []struct {
		name    string
		realm   string
		target  string
		refused bool
	}{
		{"ShouldRefuseWithoutARealm", realm, "", true},
		{"ShouldAcceptTheConfiguredRealm", realm, asRealm, false},
		{"ShouldAcceptTheRealmOfTheReply", realm, realm, false},
		{"ShouldAcceptNoneWhereTheRealmIsTheSame", asRealm, "", false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			kdc := newASKDC(t, func(_ int, req messages.ASReq) []byte {
				req.ReqBody.Realm = tc.realm

				return asRepReply(t, req, "")
			})

			kpasswd, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)

			asked := make(chan struct{}, 1)

			go func() {
				if c, err := kpasswd.Accept(); err == nil {
					asked <- struct{}{}

					_ = c.Close()
				}
			}()

			t.Cleanup(func() { _ = kpasswd.Close() })

			cl := asClient(t, kdc.addr)
			cl.Config.LibDefaults.Canonicalize = true
			cl.Config.LibDefaults.UDPPreferenceLimit = 1
			cl.Config.Realms = []config.Realm{
				{Realm: asRealm, KDC: []string{kdc.addr}, KPasswdServer: []string{kpasswd.Addr().String()}},
				{Realm: realm, KDC: []string{kdc.addr}, KPasswdServer: []string{kpasswd.Addr().String()}},
			}

			_, err = cl.SetPasswd(types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "target"), tc.target, "new")
			require.Error(t, err)

			if tc.refused {
				assert.ErrorContains(t, err, guessed)
				assert.Empty(t, asked)

				return
			}

			// The server above never answers, but it was asked.
			assert.NotContains(t, err.Error(), guessed)
			assert.Eventually(t, func() bool { return len(asked) == 1 }, time.Second, time.Millisecond)
		})
	}
}

func TestLoginIgnoresThePWSaltOfAnError(t *testing.T) {
	t.Parallel()

	kdc := newASKDC(t, func(n int, req messages.ASReq) []byte {
		if n == 1 {
			return krbErrorReply(t, errorcode.KDC_ERR_PREAUTH_REQUIRED, append(saltPAData(t, ""), types.PAData{PADataType: patype.PA_PW_SALT, PADataValue: []byte(bogusSalt)}))
		}

		return asRepReply(t, req, "")
	})
	cl := asClient(t, kdc.addr)

	require.NoError(t, cl.Login())

	reqs := kdc.seen()
	require.Len(t, reqs, 2)
	assert.NoError(t, decryptEncTimestamp(t, reqs[1], defaultSaltKey(t, cl)))
}

// RFC 3244 Section 2.
func TestDialSendKPasswd(t *testing.T) {
	testCases := []struct {
		name     string
		have     int
		onlyUDP  bool
		expected string
		err      string
	}{
		{name: "PrefersUDP", have: 1465, expected: "reply"},
		{name: "FallsBackFromTCP", have: 2, expected: "reply"},
		{name: "OnlyTCP", have: 1, err: "connection refused"},
		{name: "FallsBackWithoutServersForTCP", have: 2, onlyUDP: true, expected: "reply"},
		{name: "OnlyTCPWithoutServersForTCP", have: 1, onlyUDP: true, err: "no servers for TCP"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			pc, err := net.ListenPacket("udp", "127.0.0.1:0")
			require.NoError(t, err)

			t.Cleanup(func() { _ = pc.Close() })

			go func() {
				b := make([]byte, 64)

				if _, addr, err := pc.ReadFrom(b); err == nil {
					_, _ = pc.WriteTo([]byte("reply"), addr)
				}
			}()

			cl := asClient(t, "")
			cl.Config.LibDefaults.UDPPreferenceLimit = tc.have

			got, err := cl.dialSendKPasswd(func(tcp bool) (int, map[int]string, error) {
				if tcp && tc.onlyUDP {
					return 0, nil, errors.New("no servers for TCP")
				}

				return 1, map[int]string{1: pc.LocalAddr().String()}, nil
			}, []byte("request"))
			assert.Equal(t, tc.expected, string(got))

			if tc.err != "" {
				assert.ErrorContains(t, err, tc.err)

				return
			}

			assert.NoError(t, err)
		})
	}
}

func renamedReply(t *testing.T, b []byte, cname string) []byte {
	t.Helper()

	var rep messages.ASRep

	require.NoError(t, rep.Unmarshal(b))

	rep.CName = types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, cname)

	b, err := rep.Marshal()
	require.NoError(t, err)

	return b
}
