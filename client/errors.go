// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"errors"

	"github.com/go-krb5/krb5/internal/pkinit"
)

// ErrNotForwardable is returned when the client's TGT cannot be forwarded because the KDC did not mark it
// FORWARDABLE. RFC 4120 Section 3.3 honors the FORWARDED option "only if the FORWARDABLE flag is set in the TGT".
// Callers match against it with [errors.Is].
var ErrNotForwardable = errors.New("the client's ticket granting ticket is not forwardable")

// ErrEvidenceNotForwardable is returned when the ticket of the user doesn't have the FORWARDABLE flag, so it cannot be the
// evidence of a constrained delegation request. It is either the protocol transition ticket that the KDC issued, or one
// that was given to S4U2Proxy. Callers match against it with [errors.Is].
var ErrEvidenceNotForwardable = errors.New("the ticket of the user is not forwardable")

// ErrDestroyed is returned when Client.Destroy was called while the client logged in or followed a referral. Callers
// match against it with [errors.Is].
var ErrDestroyed = errors.New("the client was destroyed")

// ErrUntrustedKDC is returned when a client logs in with a certificate, and that of the KDC isn't from a trust anchor or
// not for a KDC of the realm. Callers match against it with [errors.Is].
var ErrUntrustedKDC = pkinit.ErrUntrustedKDC

// ErrEncryptedTimestampDisabled is returned when the KDC requires pre-authentication and doesn't offer SPAKE, or has
// refused its groups, and the configuration of the realm rules out the encrypted timestamp. Callers match against it
// with [errors.Is].
var ErrEncryptedTimestampDisabled = errors.New("the KDC did not use SPAKE, and the encrypted timestamp is disabled")

var (
	errWithoutPKINIT  = errors.New("the KDC did not use PKINIT for the client")
	errWithoutAnchors = errors.New("there are no trust anchors for the certificate of the KDC")
)
