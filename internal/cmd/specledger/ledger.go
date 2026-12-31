// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"io/fs"
	"slices"
	"strings"
)

// Ledger returns the pages of the ledger for the code in files by their path, and the problems with the comments and catalog
// which must be corrected.
func Ledger(catalog, files fs.FS) (pages map[string][]byte, problems []string, err error) {
	documents, err := loadCatalog(catalog)
	if err != nil {
		return nil, nil, err
	}

	comments, problems, err := loadComments(files)
	if err != nil {
		return nil, nil, err
	}

	problems = append(problems, resolve(documents, comments)...)

	return render(documents), problems, nil
}

// resolve adds the comments to the requirements they refer to.
func resolve(documents []*document, comments []comment) (problems []string) {
	known := map[key]*requirement{}

	for _, d := range documents {
		for _, r := range d.Requirements {
			known[key{reference: r.Reference, qualifier: r.Qualifier}] = r
		}
	}

	for _, c := range comments {
		r := known[key{reference: c.Reference, qualifier: c.Qualifier}]

		switch {
		case r == nil:
			problems = append(problems, fmt.Sprintf("%s: '%s' with the qualifier '%s' is not in the catalog", c.position(), c.Reference, c.Qualifier))

			continue
		case r.Stated != "":
			problems = append(problems, fmt.Sprintf("%s: '%s' has a comment, and the catalog has a status for it", c.position(), c.Reference))
		case c.Status == statusScope && !strings.HasPrefix(c.Reference, prefixASVS):
			problems = append(problems, fmt.Sprintf("%s: '%s' can't have the status '%s'", c.position(), c.Reference, c.Status))
		}

		r.Comments = append(r.Comments, c)
	}

	for _, d := range documents {
		for _, r := range d.Requirements {
			if len(r.Comments) == 0 && r.Stated == "" {
				problems = append(problems, fmt.Sprintf("'%s' with the qualifier '%s' has neither a comment nor a status", r.Reference, r.Qualifier))
			}
		}
	}

	return problems
}

func render(documents []*document) (pages map[string][]byte) {
	b := &strings.Builder{}

	b.WriteString(header)

	summarize(b, documents)
	missing(b, documents)
	gaps(b, documents)

	pages = map[string][]byte{pathLedger: []byte(b.String())}

	for _, d := range documents {
		if len(d.Requirements) != 0 {
			pages[d.page()] = detail(d)
		}
	}

	return pages
}

func summarize(b *strings.Builder, documents []*document) {
	b.WriteString("\n## Summary\n\nThe number of requirements with each status. Those of a document marked with * are only the ones which apply to the library, and\n" +
		"those of the others are all of them.\n\n| Specification | Title | " + strings.Join(statuses, " | ") + " |\n|---|---|" + strings.Repeat("---:|", len(statuses)) + "\n")

	for _, d := range documents {
		if len(d.Requirements) == 0 {
			continue
		}

		counts := map[string]int{}

		for _, r := range d.Requirements {
			counts[r.status()]++
		}

		name := fmt.Sprintf("[%s](%s)", d.Name, d.page())
		if d.Coverage == coverageApplicable {
			name += " *"
		}

		cells := make([]string, 0, 2+len(statuses))
		cells = append(cells, name, d.Title)

		for _, status := range statuses {
			cells = append(cells, fmt.Sprint(counts[status]))
		}

		row(b, cells...)
	}
}

// missing writes what the library has nothing for, first whole documents and then parts of the others.
func missing(b *strings.Builder, documents []*document) {
	b.WriteString("\n## Missing\n\n### Specifications which are not implemented\n\n| Specification | Title | Reason |\n|---|---|---|\n")

	for _, d := range documents {
		if d.Status == statusNone {
			row(b, d.Name, d.Title, d.Reason)
		}
	}

	b.WriteString("\n### Specifications which do not apply\n\n| Specification | Title | Reason |\n|---|---|---|\n")

	for _, d := range documents {
		if d.Status == statusNotApplicable {
			row(b, d.Name, d.Title, d.Reason)
		}
	}

	b.WriteString("\n### Parts which are not implemented\n\nThe requirements which no code refers to, as there is none for them.\n\n" +
		"| Requirement | Qualifier | Summary | Reason |\n|---|---|---|---|\n")

	for _, d := range documents {
		for _, r := range d.Requirements {
			if len(r.Comments) == 0 && r.Stated == statusNone {
				row(b, r.Reference, r.Qualifier, r.Summary, r.Reason)
			}
		}
	}
}

// gaps writes only the comments which aren't full, as a requirement can be met by some of the code it applies to.
func gaps(b *strings.Builder, documents []*document) {
	b.WriteString("\n## Gaps\n\nThe requirements which the code does not implement in full, and the comments which describe why.\n")

	for _, qualifier := range slices.Concat(qualifiers, levels) {
		found := false

		for _, d := range documents {
			for _, r := range d.Requirements {
				status := r.status()

				if r.Qualifier != qualifier || len(r.Comments) == 0 || (status != statusPartial && status != statusNone) {
					continue
				}

				if !found {
					b.WriteString("\n### " + qualifier + "\n\n| Requirement | Status | Gap |\n|---|---|---|\n")

					found = true
				}

				comments := slices.DeleteFunc(slices.Clone(r.Comments), func(c comment) bool { return c.Status == statusFull })

				row(b, r.Reference, status, locations(comments, ""))
			}
		}
	}
}

func detail(d *document) (content []byte) {
	b := &strings.Builder{}

	fmt.Fprintf(b, "%s# %s\n\n%s. See the [ledger](../../%s) for what the terms mean.\n\n", headerGenerated, d.Name, d.Title, pathLedger)
	b.WriteString("| Requirement | Qualifier | Status | Summary | Code or reason |\n|---|---|---|---|---|\n")

	for _, r := range d.Requirements {
		text := r.Reason
		if len(r.Comments) != 0 {
			text = locations(r.Comments, "../../")
		}

		row(b, strings.TrimPrefix(r.Reference, d.Name+" "), r.Qualifier, r.status(), r.Summary, text)
	}

	return []byte(b.String())
}

// locations links to the code from a page, for which root is the path to the root of the repository.
func locations(comments []comment, root string) (text string) {
	lines := make([]string, len(comments))

	for i, c := range comments {
		lines[i] = fmt.Sprintf("%s [`%s`](%s%s): %s", c.Status, c.Symbol, root, c.File, c.Note)
	}

	return strings.Join(lines, "<br>")
}

func row(b *strings.Builder, cells ...string) {
	for i, cell := range cells {
		cells[i] = strings.ReplaceAll(cell, "|", `\|`)
	}

	b.WriteString("| " + strings.Join(cells, " | ") + " |\n")
}
