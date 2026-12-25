// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package kadmin

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/keytab"
)

func TestMITChangePasswordExchange(t *testing.T) {
	t.Parallel()

	b, err := os.ReadFile("../test/testdata/mit/kpasswd.json")
	require.NoError(t, err)

	var fixture struct {
		Keytab string `json:"changepw_keytab"`
		Realm  string `json:"realm"`
		Cases  []struct {
			Name        string `json:"name"`
			NewPassword string `json:"new_password"`
			Exchanges   []struct {
				Request string `json:"request"`
				Reply   string `json:"reply"`
			} `json:"exchanges"`
		} `json:"cases"`
	}

	require.NoError(t, json.Unmarshal(b, &fixture))

	ktb, err := base64.StdEncoding.DecodeString(fixture.Keytab)
	require.NoError(t, err)

	kt := keytab.New()
	require.NoError(t, kt.Unmarshal(ktb))

	expected := map[string]uint16{"success": resultSuccess, "policy": resultSoftError}
	require.Len(t, fixture.Cases, len(expected))

	for _, c := range fixture.Cases {
		t.Run(c.Name, func(t *testing.T) {
			t.Parallel()

			require.Len(t, c.Exchanges, 1)

			raw, err := hex.DecodeString(c.Exchanges[0].Request)
			require.NoError(t, err)

			require.Greater(t, len(raw), 6)
			assert.Equal(t, len(raw), int(binary.BigEndian.Uint16(raw)))

			req := Request{Version: binary.BigEndian.Uint16(raw[2:])}
			split := 6 + int(binary.BigEndian.Uint16(raw[4:]))

			require.NoError(t, req.APREQ.Unmarshal(raw[6:split]))
			require.NoError(t, req.KRBPriv.Unmarshal(raw[split:]))
			assert.Equal(t, VersionChangePassword, req.Version)

			again, err := req.Marshal()
			require.NoError(t, err)
			assert.Equal(t, raw, again)

			require.NoError(t, req.APREQ.Ticket.DecryptEncPart(kt, nil))

			session := req.APREQ.Ticket.DecryptedEncPart.Key
			require.NoError(t, req.APREQ.DecryptAuthenticator(session))

			subkey := req.APREQ.Authenticator.SubKey
			require.NotEmpty(t, subkey.KeyValue)
			require.NoError(t, req.KRBPriv.DecryptEncPart(subkey))
			assert.Equal(t, c.NewPassword, string(req.KRBPriv.DecryptedEncPart.UserData))

			raw, err = hex.DecodeString(c.Exchanges[0].Reply)
			require.NoError(t, err)

			var rep Reply

			require.NoError(t, rep.Unmarshal(raw))
			assert.False(t, rep.IsKRBError)
			require.NoError(t, rep.Decrypt(subkey))
			assert.Equal(t, expected[c.Name], rep.ResultCode)
		})
	}
}
