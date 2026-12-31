// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRepositoryShouldHaveCurrentLedger(t *testing.T) {
	assert.NoError(t, run(pathRoot, pathRoot, true))
}

func TestRunShouldWriteThenDetectStaleLedger(t *testing.T) {
	testCases := []struct {
		name string
		have string
	}{
		{name: "ShouldDetectChangedLedger", have: pathLedger},
		{name: "ShouldDetectChangedPage", have: pathPages + "/rfc4120.md"},
		{name: "ShouldDetectUnknownPage", have: pathPages + "/rfc1.md"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			output := t.TempDir()

			require.NoError(t, run(pathRoot, output, false))
			require.NoError(t, run(pathRoot, output, true))
			require.NoError(t, os.WriteFile(filepath.Join(output, tc.have), []byte("stale"), 0o600))

			assert.ErrorIs(t, run(pathRoot, output, true), errStale)
		})
	}
}

func TestLedger(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected []string
		problems []string
	}{
		{
			name: "ShouldRenderCommentOfMethod",
			have: "func (t *T) Do() {\n\t// RFC1 §1.1 (MUST / FULL): The first\n\t// and second line.\n\t_ = 1\n}",
			expected: []string{
				"| §1.1 | MUST | FULL | First. | FULL [`T.Do`](../../code.go): The first and second line. |",
				"| [RFC1](docs/ledger/rfc1.md) * | One | 1 | 0 | 1 | 0 | 1 |",
				"| RFC1 §1.2 | SHOULD | Second. | Nothing does. |",
				"| §A.1 | INFO | N/A | Third. | It is for a KDC. |",
				"### Specifications which are not implemented\n\n| Specification | Title | Reason |\n|---|---|---|\n| RFC2 | Two | Not needed. |",
			},
		},
		{
			name:     "ShouldRenderScopeOfASVS",
			have:     "// RFC1 §1.1 (MUST / FULL): One.\n//\n// ASVS v5.0.0-1.1.1 (L1 / SCOPE): Two.\nvar x int",
			expected: []string{"| v5.0.0-1.1.1 | L1 | SCOPE | Fourth. | SCOPE [`x`](../../code.go): Two. |"},
		},
		{
			name:     "ShouldBePartialWithDifferentStatuses",
			have:     "// RFC1 §1.1 (MUST / FULL): One.\n// RFC1 §1.1 (MUST / NONE): Two.\nvar x int",
			expected: []string{"### MUST\n\n| Requirement | Status | Gap |\n|---|---|---|\n| RFC1 §1.1 | PARTIAL | NONE [`x`](code.go): Two. |"},
		},
		{
			name:     "ShouldEndNoteAtBlankLineLinkOrDirective",
			have:     "// RFC1 §1.1 (MUST / FULL): One.\n//\n// Other.\n\n// RFC1 §1.1 (MUST / FULL): Two.\n// See: https://example.com\n\n// RFC1 §1.1 (MUST / FULL): Three.\n//nolint:all\nvar x int",
			expected: []string{": One.<br>", ": Two.<br>", ": Three. |"},
		},
		{
			name:     "ShouldEscapeTable",
			have:     "// RFC1 §1.1 (MUST / FULL): One | two.\ntype x int",
			expected: []string{`One \| two.`},
		},
		{
			name:     "ShouldReportMissingComment",
			have:     "var x int",
			problems: []string{"'RFC1 §1.1' with the qualifier 'MUST' has neither a comment nor a status"},
		},
		{
			name:     "ShouldReportUnknownRequirement",
			have:     "// RFC1 §1.1 (MUST / FULL): One.\n// RFC1 §1.1 (SHOULD / FULL): Two.\nvar x int",
			problems: []string{"code.go:4: 'RFC1 §1.1' with the qualifier 'SHOULD' is not in the catalog"},
		},
		{
			name:     "ShouldReportCommentOfRequirementWithStatus",
			have:     "// RFC1 §1.1 (MUST / FULL): One.\n// RFC1 §1.2 (SHOULD / FULL): Two.\nvar x int",
			problems: []string{"code.go:4: 'RFC1 §1.2' has a comment, and the catalog has a status for it"},
		},
		{
			name:     "ShouldReportScopeExceptForASVS",
			have:     "// RFC1 §1.1 (MUST / SCOPE): One.\nvar x int",
			problems: []string{"code.go:3: 'RFC1 §1.1' can't have the status 'SCOPE'"},
		},
		{
			name: "ShouldReportMalformedComments",
			have: "// RFC1 §1.1 (MUST / FULL): One.\n// RFC1 §1.1 (MUST / DONE): Two.\n// RFC 1 §1.1: Three.\n// ASVS v5.0.0-1.1: Four.\nvar x int",
			problems: []string{
				"code.go:4: the comment is malformed: RFC1 §1.1 (MUST / DONE): Two.",
				"code.go:5: the comment is malformed: RFC 1 §1.1: Three.",
				"code.go:6: the comment is malformed: ASVS v5.0.0-1.1: Four.",
			},
		},
	}

	catalog := fstest.MapFS{
		"catalog/index.csv": {Data: []byte("document,title,coverage,status,reason\nRFC1,One,applicable,,\nRFC2,Two,none,NONE,Not needed.\nASVS,Three,all,,\n")},
		"catalog/rfc1.csv":  {Data: []byte("section,qualifier,summary,status,reason\n1.1,MUST,First.,,\n1.2,SHOULD,Second.,NONE,Nothing does.\nA.1,INFO,Third.,N/A,It is for a KDC.\n")},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			status := ",SCOPE,Of the application."
			if tc.name == "ShouldRenderScopeOfASVS" {
				status = ",,"
			}

			catalog["catalog/asvs.csv"] = &fstest.MapFile{Data: []byte("section,qualifier,summary,status,reason\n1.1.1,L1,Fourth." + status + "\n")}

			files := fstest.MapFS{
				"code.go":          {Data: []byte("package code\n\n" + tc.have + "\n")},
				"code_test.go":     {Data: []byte("package code\n\n// RFC1 §9 (MUST / FULL): Ignored.\n")},
				"code_gen.go":      {Data: []byte("package code\n\n// RFC1 §9 (MUST / FULL): Ignored.\n")},
				"specs/code.go":    {Data: []byte("not code")},
				"test/code.go":     {Data: []byte("not code")},
				"testdata/code.go": {Data: []byte("not code")},
			}

			pages, problems, err := Ledger(catalog, files)

			require.NoError(t, err)
			assert.Equal(t, tc.problems, problems)

			have := string(slices.Concat(pages[pathLedger], pages[pathPages+"/rfc1.md"], pages[pathPages+"/asvs.md"]))

			for _, expected := range tc.expected {
				assert.Contains(t, have, expected)
			}
		})
	}
}

func TestLedgerShouldErrorOnMalformedCatalog(t *testing.T) {
	const index = "document,title,coverage,status,reason\n"

	testCases := []struct {
		name  string
		index string
		have  string
	}{
		{name: "ShouldErrorOnHeader", index: "document\n"},
		{name: "ShouldErrorOnRepeatedDocument", index: index + "RFC1,One,all,,\nRFC1,One,all,,\n", have: "section,qualifier,summary,status,reason\n"},
		{name: "ShouldErrorOnCoverage", index: index + "RFC1,One,some,,\n"},
		{name: "ShouldErrorOnMissingReason", index: index + "RFC1,One,none,NONE,\n"},
		{name: "ShouldErrorOnRepeatedRequirement", index: index + "RFC1,One,all,,\n", have: "section,qualifier,summary,status,reason\n1,MUST,One.,,\n1,MUST,One.,,\n"},
		{name: "ShouldErrorOnQualifier", index: index + "RFC1,One,all,,\n", have: "section,qualifier,summary,status,reason\n1,L1,One.,,\n"},
		{name: "ShouldErrorOnStatus", index: index + "RFC1,One,all,,\n", have: "section,qualifier,summary,status,reason\n1,MUST,One.,FULL,One.\n"},
		{name: "ShouldErrorOnStatusWithoutReason", index: index + "RFC1,One,all,,\n", have: "section,qualifier,summary,status,reason\n1,MUST,One.,NONE,\n"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := Ledger(fstest.MapFS{"catalog/index.csv": {Data: []byte(tc.index)}, "catalog/rfc1.csv": {Data: []byte(tc.have)}}, fstest.MapFS{})

			assert.ErrorIs(t, err, errCatalog)
		})
	}
}
