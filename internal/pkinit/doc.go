// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package pkinit implements the side of the client in PKINIT with Diffie-Hellman: RFC 4556, with the key derivation of RFC
// 8636, the freshness token of RFC 8070 and the elliptic curves of RFC 5349.
//
// RFC4556 §3.1.2 (MUST / NONE): there is no delivery of the reply key by public key encryption, which has no forward
// secrecy. MIT has removed it as well.
// MS-PKCA §2.2 (SHOULD / PARTIAL): the messages are those of RFC 4556, with the curves and the signatures that Windows has.
// SHA-1 is only verified, and only when it is allowed.
// MS-PKCA §2.2.4 (INFO / PARTIAL): the reply with Diffie-Hellman is read, and the one with EnvelopedData is not.
// RFC4556 §3.1.3 (MUST / FULL): all structures are encoded in DER.
package pkinit
