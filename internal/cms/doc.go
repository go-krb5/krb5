// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package cms implements what PKINIT needs of the Cryptographic Message Syntax of RFC 5652: content that one signer has
// signed, or none.
//
// It has neither encryption nor countersignatures, and only reads DER.
//
// RFC4556 §3.1.3 (SHOULD / FULL): CMS objects are encoded in DER. Those of others have to be as well.
// RFC5652 §1 (INFO / PARTIAL): of the content types only ContentInfo and SignedData are implemented.
package cms
