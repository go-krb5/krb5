// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package fixture

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Read returns the text of a file, without the line break at its end. The path is relative to the package of the test.
func Read(t testing.TB, path string) string {
	t.Helper()

	b, err := os.ReadFile(path)
	require.NoError(t, err)

	return strings.TrimSuffix(string(b), "\n")
}

// ASN1 returns a vector of MIT krb5 in hexadecimal. The name is that in test/fixtures/mit/asn1.txt, without the prefix
// encode_krb5_, such as "ticket" or "authenticator(optionals NULL)".
func ASN1(t testing.TB, name string) string {
	t.Helper()

	for line := range strings.Lines(Read(t, "../test/fixtures/mit/asn1.txt")) {
		if vector, ok := strings.CutPrefix(line, "encode_krb5_"+name+": "); ok {
			return strings.ReplaceAll(strings.TrimSpace(vector), " ", "")
		}
	}

	require.Fail(t, "no such vector", name)

	return ""
}
