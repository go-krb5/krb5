// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package types

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/asn1tools"
	"github.com/go-krb5/krb5/iana/nametype"
)

func TestPrincipalNameGetSalt(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		have     PrincipalName
		realm    string
		expected string
	}{
		{
			name:     "TwoComponents",
			have:     PrincipalName{NameType: 1, NameString: []string{"firststring", "secondstring"}},
			realm:    "TEST.GOKRB5",
			expected: "TEST.GOKRB5firststringsecondstring",
		},
		{
			name:     "UTF8Octets",
			have:     NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "jurišić"),
			realm:    "ATHENA.MIT.EDU",
			expected: "ATHENA.MIT.EDUjurišić",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, []byte(tc.expected), []byte(tc.have.GetSalt(tc.realm)))
		})
	}
}

func TestParseSPNString(t *testing.T) {
	testCases := []struct {
		name               string
		have               string
		expectedRealm      string
		expectedComponents []string
	}{
		{name: "ServiceWithRealm", have: "HTTP/www.example.com@REALM.COM", expectedRealm: "REALM.COM", expectedComponents: []string{"HTTP", "www.example.com"}},
		{name: "ServiceWithoutRealm", have: "HTTP/www.example.com", expectedRealm: "", expectedComponents: []string{"HTTP", "www.example.com"}},
		{name: "HostWithRealm", have: "www.example.com@REALM.COM", expectedRealm: "REALM.COM", expectedComponents: []string{"www.example.com"}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			pn, realm := ParseSPNString(tc.have)
			assert.Equal(t, tc.expectedRealm, realm)
			assert.Equal(t, nametype.KRB_NT_PRINCIPAL, pn.NameType)
			assert.Equal(t, tc.expectedComponents, pn.NameString)
		})
	}
}

func TestPrincipalNameMarshalsUTF8ComponentsAsTheirOctets(t *testing.T) {
	t.Parallel()

	pn := NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "jurišić/admin")

	b, err := asn1tools.Marshal(pn)
	require.NoError(t, err)

	for _, c := range pn.NameString {
		expected := append([]byte{0x1b, byte(len(c))}, c...) //nolint:gosec

		assert.True(t, bytes.Contains(b, expected), "component %q is not a GeneralString of its UTF-8 octets", c)
	}

	var back PrincipalName

	_, err = asn1.Unmarshal(b, &back, asn1.WithUnmarshalAllowTypeGeneralString(true))
	require.NoError(t, err)
	assert.Equal(t, pn, back)
}
