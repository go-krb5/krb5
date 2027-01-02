// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package modp implements the Diffie-Hellman key exchange with the MODP groups that RFC 4556 Section 3.2.1 requires,
// which the standard library doesn't have. The time that it takes doesn't depend on the private key.
//
// The modular exponentiation is the multiplication of Montgomery ("Modular Multiplication Without Trial Division", 1985)
// with a fixed window.
package modp
