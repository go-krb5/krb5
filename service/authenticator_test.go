// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/x/identity"
)

func TestImplementsInterface(t *testing.T) {
	t.Parallel()

	var s KRB5BasicAuthenticator

	a := new(identity.Authenticator)
	assert.Implements(t, a, s)
}

func TestParseBasicHeaderValue(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		value    string
		domain   string
		username string
		password string
		err      bool
	}{
		{name: "UsernameOnly", value: "testuser:passwd", username: "testuser", password: "passwd"},
		{name: "DomainQualified", value: `TEST.GOKRB5\testuser:passwd`, domain: "TEST.GOKRB5", username: "testuser", password: "passwd"},
		{name: "UserPrincipalName", value: "testuser@TEST.GOKRB5:passwd", domain: "TEST.GOKRB5", username: "testuser", password: "passwd"},
		{name: "PasswordContainingAColon", value: "testuser:pass:wd", username: "testuser", password: "pass:wd"},
		{name: "EmptyPassword", value: "testuser:", username: "testuser"},
		{name: "NoColon", value: "nocolonhere", err: true},
		{name: "Empty", value: "", err: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			require.NotPanics(t, func() {
				domain, username, password, err := parseBasicHeaderValue(base64.StdEncoding.EncodeToString([]byte(tc.value)))

				if tc.err {
					assert.Error(t, err)
					return
				}

				require.NoError(t, err)
				assert.Equal(t, tc.domain, domain)
				assert.Equal(t, tc.username, username)
				assert.Equal(t, tc.password, password)
			})
		})
	}
}
