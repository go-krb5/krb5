// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package messages

import (
	"io"
	"log"
)

// maxTransitedLength bounds the transited field that is decoded, which comes from KDCs of other realms.
const maxTransitedLength = 4096

const s4uOptionUseReplyKeyUsage = 2

// discardLogger stands in for a nil *log.Logger. Writing to a nil one dereferences its mutex and panics rather
// than discarding, and callers reach here holding whatever service.Settings.Logger returned, which is nil unless
// a logger was configured.
//
// DEFAULT MISS ASVS v5.0.0-16.3.4: Failures should be logged. Without a logger these messages are discarded.
var discardLogger = log.New(io.Discard, "", 0)
