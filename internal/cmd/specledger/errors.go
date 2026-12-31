// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
)

var (
	errCatalog = errors.New("the catalog is malformed")
	errStale   = errors.New("the ledger is not up to date")
)
