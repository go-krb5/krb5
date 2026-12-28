// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"encoding/hex"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/iana/errorcode"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/internal/fixture"
	"github.com/go-krb5/krb5/keytab"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
)

func TestVerifyAPREQSameTimeAuthenticators(t *testing.T) {
	t.Parallel()

	const (
		first  = 0
		second = 1
	)

	type presentation struct {
		req      int
		distinct bool
		replay   bool
	}

	testCases := []struct {
		name          string
		client        string
		presentations []presentation
	}{
		{
			name:   "ShouldRefuseADistinctAuthenticatorByDefault",
			client: "sametimedefault",
			presentations: []presentation{
				{req: first},
				{req: second, replay: true},
			},
		},
		{
			name:   "ShouldAcceptADistinctAuthenticatorOnceWhenSet",
			client: "sametimedistinct",
			presentations: []presentation{
				{req: first, distinct: true},
				{req: second, distinct: true},
				{req: first, distinct: true, replay: true},
				{req: second, distinct: true, replay: true},
			},
		},
		{
			name:   "ShouldRefuseByDefaultWhatAnotherServiceRecordedWithTheOptionSet",
			client: "sametimestrictafter",
			presentations: []presentation{
				{req: first, distinct: true},
				{req: first, replay: true},
				{req: second, replay: true},
			},
		},
		{
			name:   "ShouldRefuseWhenSetWhatAnotherServiceRecordedByDefault",
			client: "sametimedistinctafter",
			presentations: []presentation{
				{req: first},
				{req: first, distinct: true, replay: true},
				{req: second, distinct: true},
			},
		},
		{
			name:   "ShouldRememberAnAuthenticatorThatWasRefused",
			client: "sametimerefused",
			presentations: []presentation{
				{req: first},
				{req: second, replay: true},
				{req: second, distinct: true, replay: true},
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			wires, kt := sameTimeAPReqs(t, tc.client)

			for i, p := range tc.presentations {
				var req messages.APReq
				require.NoError(t, req.Unmarshal(wires[p.req]))

				ok, creds, err := VerifyAPREQ(&req, NewSettings(kt, AcceptDistinctAuthenticatorsWithSameTime(p.distinct)))

				if !p.replay {
					require.NoError(t, err, "presentation %d", i)
					assert.True(t, ok, "presentation %d", i)

					continue
				}

				assert.False(t, ok, "presentation %d", i)
				assert.Nil(t, creds, "presentation %d", i)

				var krberr messages.KRBError
				require.ErrorAs(t, err, &krberr, "presentation %d", i)
				assert.Equal(t, errorcode.KRB_AP_ERR_REPEAT, krberr.ErrorCode, "presentation %d", i)
			}
		})
	}
}

func sameTimeAPReqs(t *testing.T, client string) (wires [2][]byte, kt *keytab.Keytab) {
	t.Helper()

	b, err := hex.DecodeString(fixture.Read(t, "../test/fixtures/gokrb5/http.keytab.hex"))
	require.NoError(t, err)

	kt = keytab.New()
	require.NoError(t, kt.Unmarshal(b))

	cname := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, client)
	sname := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "HTTP/host.test.gokrb5")
	st := time.Now().UTC()

	tkt, key, err := messages.NewTicket(cname, testSRealm, sname, testSRealm, types.NewKrbFlags(), kt, 18, 1,
		st, st, st.Add(time.Hour), st.Add(time.Hour))
	require.NoError(t, err)

	auth, err := types.NewAuthenticator(testSRealm, cname)
	require.NoError(t, err)

	for i := range wires {
		require.NoError(t, auth.GenerateSeqNumberAndSubKey(18, 32))

		req, err := messages.NewAPReq(tkt, key, auth)
		require.NoError(t, err)

		wires[i], err = req.Marshal()
		require.NoError(t, err)
	}

	return wires, kt
}
