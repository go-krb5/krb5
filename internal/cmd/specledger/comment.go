// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path"
	"strings"
)

// comment is a comment in the code which refers to a requirement.
type comment struct {
	Qualifier string
	Status    string
	Reference string
	Note      string

	// File is the path of the file, and Symbol is the name of the declaration the comment belongs to. The line is not included in
	// the ledger as it would otherwise change with unrelated code.
	File   string
	Symbol string
	Line   int
}

// position returns the location for an error.
func (c comment) position() string {
	return fmt.Sprintf("%s:%d", c.File, c.Line)
}

// loadComments returns the comments of every file which is not generated or a test, and a problem for each which is malformed.
func loadComments(files fs.FS) (comments []comment, problems []string, err error) {
	err = fs.WalkDir(files, ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if entry.IsDir() {
			if name != "." && strings.HasPrefix(entry.Name(), ".") || name == directorySpecs || name == directoryTest || entry.Name() == directoryTestdata {
				return fs.SkipDir
			}

			return nil
		}

		if path.Ext(name) != suffixGo || strings.HasSuffix(name, suffixGenerated) || strings.HasSuffix(name, suffixTest) {
			return nil
		}

		data, err := fs.ReadFile(files, name)
		if err != nil {
			return err
		}

		found, malformed, err := parseComments(name, data)

		comments, problems = append(comments, found...), append(problems, malformed...)

		return err
	})

	return comments, problems, err
}

func parseComments(name string, data []byte) (comments []comment, problems []string, err error) {
	set := token.NewFileSet()

	file, err := parser.ParseFile(set, name, data, parser.ParseComments)
	if err != nil {
		return nil, nil, err
	}

	for _, group := range file.Comments {
		current := -1

		for _, line := range group.List {
			text, number := strings.TrimPrefix(line.Text, "//"), set.Position(line.Pos()).Line
			trimmed := strings.TrimSpace(text)

			switch match := reReference.FindStringSubmatch(trimmed); {
			case !strings.HasPrefix(text, " "), trimmed == "", strings.HasPrefix(trimmed, "See: "):
				// Preformatted text describes the form of a comment, and a directive has no space.
				current = -1
			case match != nil:
				comments = append(comments, comment{
					Reference: match[1],
					Qualifier: match[2],
					Status:    match[3],
					Note:      match[4],
					File:      name,
					Symbol:    symbol(file, line.Pos()),
					Line:      number,
				})

				current = len(comments) - 1
			case reIntended.MatchString(trimmed):
				problems = append(problems, fmt.Sprintf("%s:%d: the comment is malformed: %s", name, number, trimmed))
				current = -1
			case current != -1:
				comments[current].Note += " " + trimmed
			}
		}
	}

	return comments, problems, nil
}

// symbol returns the name of the declaration which a position is within, or is within the documentation of.
func symbol(file *ast.File, pos token.Pos) (name string) {
	for _, declaration := range file.Decls {
		switch d := declaration.(type) {
		case *ast.FuncDecl:
			if within(d, d.Doc, pos) {
				return receiver(d) + d.Name.Name
			}
		case *ast.GenDecl:
			if !within(d, d.Doc, pos) {
				continue
			}

			for i, spec := range d.Specs {
				doc, names := describe(spec)

				// A comment which precedes the first name is for the whole declaration unless it is the documentation of the name.
				if within(spec, doc, pos) || i == len(d.Specs)-1 && len(d.Specs) == 1 {
					return names
				}
			}
		}
	}

	return "package " + file.Name.Name
}

func within(node ast.Node, doc *ast.CommentGroup, pos token.Pos) bool {
	start := node.Pos()

	if doc != nil {
		start = doc.Pos()
	}

	return pos >= start && pos <= node.End()
}

func describe(spec ast.Spec) (doc *ast.CommentGroup, name string) {
	switch s := spec.(type) {
	case *ast.TypeSpec:
		return s.Doc, s.Name.Name
	case *ast.ValueSpec:
		return s.Doc, s.Names[0].Name
	default:
		return nil, ""
	}
}

func receiver(declaration *ast.FuncDecl) (prefix string) {
	if declaration.Recv == nil {
		return ""
	}

	expression := declaration.Recv.List[0].Type

	if star, ok := expression.(*ast.StarExpr); ok {
		expression = star.X
	}

	if index, ok := expression.(*ast.IndexExpr); ok {
		expression = index.X
	}

	if name, ok := expression.(*ast.Ident); ok {
		return name.Name + "."
	}

	return ""
}
