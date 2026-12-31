// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package messages

import (
	"io"
	"log"
)

const maxTransitedLength = 4096

const s4uOptionUseReplyKeyUsage = 2

const tgsName = "krbtgt"

// ASVS v5.0.0-16.3.4 (L2 / PARTIAL): failures are only logged if the application gives a logger, such as with
// service.Logger.
var discardLogger = log.New(io.Discard, "", 0)
