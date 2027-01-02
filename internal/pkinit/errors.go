// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package pkinit

import "errors"

// ErrUntrustedKDC is returned when the certificate of the KDC is not one for the KDC of the realm.
var ErrUntrustedKDC = errors.New("the certificate of the KDC is not trusted")

// ErrOldKeyDerivation is returned for a reply with the key derivation of RFC 4556 when the policy doesn't allow it.
var ErrOldKeyDerivation = errors.New("the KDC does not have the key derivation functions of RFC 8636")

var errMalformed = errors.New("malformed PKINIT message")
