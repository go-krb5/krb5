// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
)

func main() {
	root := flag.String("root", ".", "path to the root of the repository")
	output := flag.String("output", ".", "path to write the ledger to, relative to the root")
	check := flag.Bool("check", false, "return an error if the ledger is not up to date rather than writing it")

	flag.Parse()

	if err := run(*root, filepath.Join(*root, *output), *check); err != nil {
		log.Fatal(err)
	}
}

func run(root, output string, check bool) (err error) {
	pages, problems, err := Ledger(catalogs, os.DirFS(root))
	if err != nil {
		return err
	}

	if len(problems) != 0 {
		errs := make([]error, len(problems))

		for i, problem := range problems {
			errs[i] = errors.New(problem)
		}

		return errors.Join(errs...)
	}

	if check {
		return compare(output, pages)
	}

	if err = os.MkdirAll(filepath.Join(output, pathPages), 0o750); err != nil {
		return err
	}

	for name, content := range pages {
		if err = os.WriteFile(filepath.Join(output, name), content, 0o600); err != nil {
			return err
		}
	}

	return nil
}

// compare returns an error unless the pages which were written are exactly these.
func compare(output string, pages map[string][]byte) (err error) {
	for name, content := range pages {
		have, err := os.ReadFile(filepath.Join(output, name))
		if err != nil {
			return err
		}

		if !bytes.Equal(have, content) {
			return fmt.Errorf("'%s': %w", name, errStale)
		}
	}

	entries, err := os.ReadDir(filepath.Join(output, pathPages))
	if err != nil {
		return err
	}

	for _, entry := range entries {
		if name := pathPages + "/" + entry.Name(); pages[name] == nil {
			return fmt.Errorf("'%s' is for no document: %w", name, errStale)
		}
	}

	return nil
}
