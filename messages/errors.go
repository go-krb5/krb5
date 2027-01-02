// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package messages

import (
	"errors"
)

// ErrProtocolTransitionUnconfirmed is returned by TGSRep.VerifyProtocolTransition when the KDC's reply carries no
// PA-S4U-X509-USER, as it will from a KDC that does not implement MS-SFU Section 2.2.2. Callers match against it with
// [errors.Is] to fall back to another proof that the ticket is in the name requested.
var ErrProtocolTransitionUnconfirmed = errors.New("the KDC did not return a PA-S4U-X509-USER, so the ticket cannot be shown to be in the name requested")

// ErrNoFAST is returned when a KDC answers a request that is protected with FAST without protecting its answer. Either it
// doesn't support FAST or accept the armor, or somebody on the network answered in its place. Callers match against it with
// [errors.Is].
var ErrNoFAST = errors.New("the answer of the KDC is not protected with FAST")

// ErrUnstrengthenedKey is returned when a KDC accepts an encrypted challenge without strengthening the reply key, as RFC
// 6113 Section 5.4.6 requires. Whoever records the reply can then guess the password offline. Callers match against it with
// [errors.Is].
var ErrUnstrengthenedKey = errors.New("the KDC accepted the encrypted challenge without strengthening the reply key")
