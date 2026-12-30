// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"errors"
)

// ErrNotForwardable is returned when the client's TGT cannot be forwarded because the KDC did not mark it
// FORWARDABLE. RFC 4120 Section 3.3 honors the FORWARDED option "only if the FORWARDABLE flag is set in the TGT".
// Callers match against it with [errors.Is].
var ErrNotForwardable = errors.New("the client's ticket granting ticket is not forwardable")

// ErrEvidenceNotForwardable is returned when the KDC issued the protocol transition ticket without the FORWARDABLE
// flag, so it cannot be the evidence of a constrained delegation request. Callers match against it with [errors.Is].
var ErrEvidenceNotForwardable = errors.New("the protocol transition ticket is not forwardable")

// ErrDestroyed is returned when Client.Destroy was called while the client logged in or followed a referral. Callers
// match against it with [errors.Is].
var ErrDestroyed = errors.New("the client was destroyed")
