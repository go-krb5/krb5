// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"errors"
)

// ErrBadChannelBinding identifies a channel binding verification failure. RFC 2743 Section 2.2.2 gives this failure
// its own GSS-API major status, GSS_S_BAD_BINDINGS, which is deliberately distinct from a defective token: it tells
// the initiator that its credential was sound but was presented over a channel the acceptor is not bound to, which
// is the difference between "retry" and "you may be talking to a man in the middle". Callers translating an AP_REQ
// failure into a GSS-API status match against this with [errors.Is].
var ErrBadChannelBinding = errors.New("bad channel binding")

// ErrBadDelegation identifies a failure to accept a credential a client delegated in its AP_REQ. RFC 4121 Section
// 4.1.1 makes the delegation fields present if and only if GSS_C_DELEG_FLAG is set, so a request that claims a
// delegation this service cannot read is defective rather than merely unhelpful: an acceptor has no way to tell the
// initiator that its forwarded ticket was discarded. Callers translating an AP_REQ failure into a GSS-API status
// match against this with [errors.Is].
var ErrBadDelegation = errors.New("bad delegated credential")
