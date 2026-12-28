// SPDX-FileCopyrightText: 2018 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package kadmin

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/internal/fixture"
	"github.com/go-krb5/krb5/types"
)

func TestChangePasswdDataMarshal(t *testing.T) {
	t.Parallel()

	chgpasswd := ChangePasswdData{
		NewPasswd: []byte("newpassword"),
		TargName:  types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "testuser1"),
		TargRealm: "TEST.GOKRB5",
	}

	chpwdb, err := chgpasswd.Marshal()
	require.NoError(t, err)

	b, err := hex.DecodeString(fixture.Read(t, "../test/fixtures/gokrb5/change_passwd_data.hex"))
	require.NoError(t, err)

	assert.Equal(t, b, chpwdb)
}
