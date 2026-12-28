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
