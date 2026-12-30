// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/csv"
	"fmt"
	"io/fs"
	"slices"
	"strings"
)

// document is a specification.
type document struct {
	Name     string
	Title    string
	Coverage string

	// Status and Reason are for a document as a whole, if its requirements are not in the catalog.
	Status string
	Reason string

	Requirements []*requirement
}

// file returns the path of the requirements.
func (d *document) file() string {
	return "catalog/" + strings.ToLower(d.Name) + ".csv"
}

// page returns the path of the page in the ledger.
func (d *document) page() string {
	return pathPages + "/" + strings.ToLower(d.Name) + ".md"
}

// reference returns how a comment refers to a section.
func (d *document) reference(section string) string {
	if d.Name == documentASVS {
		return prefixASVS + section
	}

	return d.Name + " §" + section
}

// requirement is a row of the catalog.
type requirement struct {
	Reference string
	Qualifier string
	Summary   string

	// Stated and Reason are for a requirement which no comment refers to, and are empty if there must be one.
	Stated string
	Reason string

	Comments []comment
}

// status returns the status of the requirement, which is partial if the comments don't all have the same one.
func (r *requirement) status() (status string) {
	if len(r.Comments) == 0 {
		return r.Stated
	}

	for _, c := range r.Comments {
		if c.Status != r.Comments[0].Status {
			return statusPartial
		}
	}

	return r.Comments[0].Status
}

// key identifies a requirement. A section can have a requirement for each qualifier.
type key struct {
	reference, qualifier string
}

// loadCatalog returns every document with its requirements in order.
func loadCatalog(files fs.FS) (documents []*document, err error) {
	rows, err := readRows(files, pathIndex, headerIndex)
	if err != nil {
		return nil, err
	}

	seen := map[string]bool{}

	for _, row := range rows {
		d := &document{Name: row[0], Title: row[1], Coverage: row[2], Status: row[3], Reason: row[4]}

		if seen[d.Name] {
			return nil, fmt.Errorf("'%s' is repeated: %w", d.Name, errCatalog)
		}

		seen[d.Name] = true

		switch stated := d.Status != "" && d.Reason != ""; {
		case d.Coverage == coverageNone && stated:
		case (d.Coverage == coverageAll || d.Coverage == coverageApplicable) && !stated:
			if d.Requirements, err = loadRequirements(files, d); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("'%s' has an unexpected coverage or status: %w", d.Name, errCatalog)
		}

		documents = append(documents, d)
	}

	return documents, nil
}

func loadRequirements(files fs.FS, d *document) (requirements []*requirement, err error) {
	rows, err := readRows(files, d.file(), headerRequirement)
	if err != nil {
		return nil, err
	}

	expected, stated := qualifiers, []string{"", statusNone, statusNotApplicable}
	if d.Name == documentASVS {
		expected, stated = levels, append(stated, statusScope)
	}

	seen := map[key]bool{}

	for _, row := range rows {
		r := &requirement{Reference: d.reference(row[0]), Qualifier: row[1], Summary: row[2], Stated: row[3], Reason: row[4]}
		id := key{reference: r.Reference, qualifier: r.Qualifier}

		switch {
		case seen[id]:
			return nil, fmt.Errorf("'%s' is repeated: %w", r.Reference, errCatalog)
		case !slices.Contains(expected, r.Qualifier), !slices.Contains(stated, r.Stated), r.Summary == "":
			return nil, fmt.Errorf("'%s' has an unexpected qualifier, status or summary: %w", r.Reference, errCatalog)
		case (r.Stated == "") != (r.Reason == ""):
			return nil, fmt.Errorf("'%s' must have both a status and a reason, or neither: %w", r.Reference, errCatalog)
		}

		seen[id] = true

		requirements = append(requirements, r)
	}

	return requirements, nil
}

func readRows(files fs.FS, name string, header []string) (rows [][]string, err error) {
	file, err := files.Open(name)
	if err != nil {
		return nil, err
	}

	defer file.Close()

	if rows, err = csv.NewReader(file).ReadAll(); err != nil {
		return nil, fmt.Errorf("'%s': %w", name, err)
	}

	if len(rows) == 0 || !slices.Equal(rows[0], header) {
		return nil, fmt.Errorf("'%s' has an unexpected header: %w", name, errCatalog)
	}

	return rows[1:], nil
}
