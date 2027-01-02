// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package spake implements the side of the client in SPAKE pre-authentication, which is RFC 9588, with the group
// edwards25519 and without a second factor.
//
// RFC9588 §4 (MUST / FULL): the full protocol and the group edwards25519 are here. The values are encoded in DER.
// RFC9588 §A (INFO / FULL): the types of its module are here, except for PA-SPAKE-HINT. That is for authentication
// sets, which the client doesn't have.
// RFC9588 §12.2.2.2 (INFO / NONE): there is no P-256, as the standard library has no supported way to add its points.
// RFC9588 §12.2.2.3 (INFO / NONE): there is no P-384, for the same reason.
// RFC9588 §12.2.2.4 (INFO / NONE): there is no P-521, for the same reason.
package spake
