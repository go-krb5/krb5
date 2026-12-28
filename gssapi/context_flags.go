// SPDX-FileCopyrightText: 2019 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package gssapi

import "github.com/go-krb5/x/encoding/asn1"

// ContextFlags flags for GSSAPI
// DEPRECATED - do not use.
type ContextFlags asn1.BitString

// NewContextFlags creates a new ContextFlags instance
// DEPRECATED - do not use.
func NewContextFlags() ContextFlags {
	var c ContextFlags

	c.BitLength = 32
	c.Bytes = make([]byte, 4)

	return c
}
