// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/iana/errorcode"
	"github.com/go-krb5/krb5/iana/patype"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
)

// RFC 6113 Sections 5.2 and 5.4.3.
func TestLoginContinuesTheConversation(t *testing.T) {
	t.Parallel()

	cookie := types.PAData{PADataType: patype.PA_FX_COOKIE, PADataValue: slices.Repeat([]byte("cookie"), 2000)}

	kdc := newASKDC(t, func(n int, req messages.ASReq) []byte {
		if n == 1 {
			return krbErrorReply(t, errorcode.KDC_ERR_PREAUTH_REQUIRED, append(saltPAData(t, kdcSalt), cookie))
		}

		return asRepReply(t, req, kdcSalt)
	})
	cl := asClient(t, kdc.addr)

	require.NoError(t, cl.Login())
	require.NoError(t, cl.Login())

	reqs := kdc.seen()
	require.Len(t, reqs, 3)
	assert.Contains(t, reqs[1].PAData, cookie)
	assert.NotEqual(t, reqs[0].ReqBody.Nonce, reqs[1].ReqBody.Nonce)
	assert.Zero(t, countPAData(reqs[2].PAData, patype.PA_FX_COOKIE))
}

func TestLoginStartsAgainWhen(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		have     []int32
		hints    bool
		assume   bool
		expected []bool
		err      string
	}{
		// RFC 6113 Section 5.2.
		{name: "TheConversationHasExpired", have: []int32{errorcode.KDC_ERR_PREAUTH_REQUIRED, errorcode.KDC_ERR_PREAUTH_EXPIRED, errorcode.KDC_ERR_PREAUTH_REQUIRED}, hints: true, expected: []bool{false, true, false, true}},
		{name: "TheConversationExpiresAgain", have: []int32{errorcode.KDC_ERR_PREAUTH_EXPIRED, errorcode.KDC_ERR_PREAUTH_EXPIRED}, expected: []bool{false, false}, err: "KDC_ERR_PREAUTH_EXPIRED"},
		// RFC 6113 Section 2.
		{name: "AGuessFailsWithoutAHint", have: []int32{errorcode.KDC_ERR_PREAUTH_FAILED}, assume: true, expected: []bool{true, false}},
		{name: "AGuessFailsWithAHint", have: []int32{errorcode.KDC_ERR_PREAUTH_FAILED}, hints: true, assume: true, expected: []bool{true, true}},
		{name: "NothingWasGuessed", have: []int32{errorcode.KDC_ERR_PREAUTH_FAILED}, expected: []bool{false}, err: "KDC_ERR_PREAUTH_FAILED"},
		{name: "ThePasswordIsWrong", have: []int32{errorcode.KDC_ERR_PREAUTH_REQUIRED, errorcode.KDC_ERR_PREAUTH_FAILED}, hints: true, expected: []bool{false, true}, err: "KDC_ERR_PREAUTH_FAILED"},
		{name: "MoreIsNeeded", have: []int32{errorcode.KDC_ERR_PREAUTH_REQUIRED, errorcode.KDC_ERR_MORE_PREAUTH_DATA_REQUIRED}, hints: true, expected: []bool{false, true}, err: "KDC_ERR_MORE_PREAUTH_DATA_REQUIRED"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			kdc := newASKDC(t, func(n int, req messages.ASReq) []byte {
				if n > len(tc.have) {
					return asRepReply(t, req, kdcSalt)
				}

				var hints types.PADataSequence
				if tc.hints {
					hints = saltPAData(t, kdcSalt)
				}

				return krbErrorReply(t, tc.have[n-1], hints)
			})
			cl := asClient(t, kdc.addr)
			cl.settings.assumePreAuthentication.Store(tc.assume)

			if err := cl.Login(); tc.err == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.err)
			}

			var (
				actual []bool
				nonces []int
			)

			for _, req := range kdc.seen() {
				actual = append(actual, countPAData(req.PAData, patype.PA_ENC_TIMESTAMP) == 1)
				nonces = append(nonces, req.ReqBody.Nonce)
			}

			assert.Equal(t, tc.expected, actual)
			assert.Len(t, slices.Compact(slices.Sorted(slices.Values(nonces))), len(nonces))
		})
	}
}
