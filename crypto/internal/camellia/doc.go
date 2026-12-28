// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package camellia implements the Camellia block cipher with keys of 128 and 256 bits, as specified in RFC 3713.
//
// The S-boxes are computed with bitwise operations rather than read from tables. No branch and no memory access depends
// on the key or the data, so neither leaks through the timing of the cache. This makes it several times slower than an
// implementation with tables.
package camellia
