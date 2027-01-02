// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package types

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/iana/nametype"
)

func TestParsePrincipalNameShouldFollowRFC1964(t *testing.T) {
	t.Parallel()

	for _, tc := range quotingTestCases() {
		t.Run(tc.in, func(t *testing.T) {
			t.Parallel()

			pn, realm, err := ParsePrincipalName(tc.in)
			require.NoError(t, err)

			assert.Equal(t, tc.components, pn.NameString)
			assert.Equal(t, tc.realm, realm)
			assert.Equal(t, tc.nameType, pn.NameType)

			spn, srealm := ParseSPNString(tc.in)
			assert.Equal(t, pn, spn)
			assert.Equal(t, realm, srealm)
		})
	}
}

func TestPrincipalNameStringShouldQuoteAsRFC1964(t *testing.T) {
	t.Parallel()

	for _, tc := range quotingTestCases() {
		if !tc.canonical {
			continue
		}

		t.Run(tc.in, func(t *testing.T) {
			t.Parallel()

			pn := PrincipalName{NameType: tc.nameType, NameString: tc.components}
			assert.Equal(t, tc.in, pn.PrincipalNameString()+"@"+tc.realm)
		})
	}
}

func TestParsePrincipalNameShouldRefuseMalformedNames(t *testing.T) {
	t.Parallel()

	for _, in := range []string{
		quotingA + "@b@" + quotingRealm,
		quotingUser + "@example.com@" + quotingRealm,
		quotingUser + "@REALM/WITH/SLASH",
		quotingUnpaired,
		quotingUser + "@REAL\x00M",
	} {
		_, _, err := ParsePrincipalName(in)
		assert.Error(t, err, "%q", in)
	}
}

func TestParseSPNStringShouldReadAMalformedNameAsBefore(t *testing.T) {
	t.Parallel()

	pn, realm := ParseSPNString(quotingA + "@b@" + quotingRealm)
	assert.Equal(t, []string{quotingA + "@b"}, pn.NameString)
	assert.Equal(t, quotingRealm, realm)
	assert.Equal(t, nametype.KRB_NT_PRINCIPAL, pn.NameType)
}

func TestNewPrincipalNameShouldUnquoteComponents(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		in         string
		components []string
	}{
		{"HTTP/" + quotingHost, []string{"HTTP", quotingHost}},
		{`a\/b/c`, []string{quotingA + "/b", "c"}},
		{quotingUser + "@example.com", []string{quotingUser + "@example.com"}},
		{quotingQuotedX, []string{quotingA + "x"}},
		{"b/" + quotingUnpaired, []string{"b", quotingUnpaired}},
	}

	for _, tc := range testCases {
		pn := NewPrincipalName(nametype.KRB_NT_ENTERPRISE, tc.in)
		assert.Equal(t, tc.components, pn.NameString, "%q", tc.in)
		assert.Equal(t, nametype.KRB_NT_ENTERPRISE, pn.NameType, "%q", tc.in)
	}
}

func TestPrincipalNameStringWithRealmShouldQuoteTheRealm(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		components []string
		realm      string
		expected   string
		unreadable bool
	}{
		{[]string{quotingUser}, "REALM.TEST", "user@REALM.TEST", false},
		{[]string{quotingUser}, "REALM@AT", `user@REALM\@AT`, false},
		{[]string{quotingUser}, "A\\B", `user@A\\B`, false},
		{[]string{quotingUser}, "A\nB\tC\bD", `user@A\nB\tC\bD`, false},
		{[]string{quotingUser}, "A/B", `user@A\/B`, true},
		{[]string{"a/b", "c@d"}, "WELLKNOWN:ANONYMOUS", `a\/b/c\@d@WELLKNOWN:ANONYMOUS`, false},
		{[]string{quotingUser}, "", "user@", false},
	}

	for _, tc := range testCases {
		pn := PrincipalName{NameType: nametype.KRB_NT_PRINCIPAL, NameString: tc.components}

		s := pn.PrincipalNameStringWithRealm(tc.realm)
		assert.Equal(t, tc.expected, s)

		if tc.unreadable {
			continue
		}

		parsed, realm, err := ParsePrincipalName(s)
		require.NoError(t, err, s)
		assert.Equal(t, tc.components, parsed.NameString, s)
		assert.Equal(t, tc.realm, realm, s)
	}
}

type quotingTestCase struct {
	in         string
	components []string
	realm      string
	nameType   int32
	canonical  bool
}

func quotingTestCases() []quotingTestCase {
	const (
		p  = nametype.KRB_NT_PRINCIPAL
		at = "@" + quotingRealm
	)

	return []quotingTestCase{
		{quotingUser, []string{quotingUser}, "", p, false},
		{quotingUser + at, []string{quotingUser}, quotingRealm, p, true},
		{"host/" + quotingHost + at, []string{"host", quotingHost}, quotingRealm, p, true},
		{"a/b/c" + at, []string{quotingA, "b", "c"}, quotingRealm, p, true},
		{`a\/b` + at, []string{"a/b"}, quotingRealm, p, true},
		{`a\@b` + at, []string{"a@b"}, quotingRealm, p, true},
		{`a\\b` + at, []string{`a\b`}, quotingRealm, p, true},
		{`a\nb\tc\bd\0e` + at, []string{"a\nb\tc\bd\x00e"}, quotingRealm, p, true},
		{quotingQuotedX, []string{"ax"}, "", p, false},
		{at, []string{""}, quotingRealm, p, true},
		{"", []string{""}, "", p, false},
		{quotingUser + "@", []string{quotingUser}, "", p, true},
		{"/" + quotingUser + at, []string{"", quotingUser}, quotingRealm, p, true},
		{"a//b", []string{quotingA, "", "b"}, "", p, false},
		{quotingUser + `@REALM\@AT`, []string{quotingUser}, "REALM@AT", p, false},
		{"üser" + at, []string{"üser"}, quotingRealm, p, true},
		{quotingTGS + "/" + quotingRealm + at, []string{quotingTGS, quotingRealm}, quotingRealm, nametype.KRB_NT_SRV_INST, true},
		{quotingTGS + at, []string{quotingTGS}, quotingRealm, p, true},
		{quotingWellKnow + "/ANONYMOUS@WELLKNOWN:ANONYMOUS", []string{quotingWellKnow, "ANONYMOUS"}, "WELLKNOWN:ANONYMOUS", nametype.KRB_NT_WELLKNOWN, true},
		{quotingWellKnow + at, []string{quotingWellKnow}, quotingRealm, p, true},
	}
}

// RFC 8062 Section 3.
func TestPrincipalNameIsAnonymous(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected bool
	}{
		{name: "AnonymousRealm", have: "WELLKNOWN/ANONYMOUS@WELLKNOWN:ANONYMOUS", expected: true},
		{name: "OtherRealm", have: "WELLKNOWN/ANONYMOUS@EXAMPLE.COM", expected: true},
		{name: "OtherName", have: "WELLKNOWN/OTHER@EXAMPLE.COM"},
		{name: "OneComponent", have: "ANONYMOUS@EXAMPLE.COM"},
		{name: "MoreComponents", have: "WELLKNOWN/ANONYMOUS/x@EXAMPLE.COM"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			pn, _, err := ParsePrincipalName(tc.have)
			require.NoError(t, err)
			assert.Equal(t, tc.expected, pn.IsAnonymous())
		})
	}
}
