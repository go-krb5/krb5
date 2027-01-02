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

// FXFastArmorAPRequest is the type of FAST armor that is made from a ticket:
// https://www.rfc-editor.org/rfc/rfc6113#section-5.4.1
const FXFastArmorAPRequest int32 = 1

const paramsArmored = "explicit,tag:0"

// The peppers are those of RFC 6113 Sections 5.4.1.1, 5.4.3 and 5.4.6.
const (
	pepperSubkeyArmor       = "subkeyarmor"
	pepperTicketArmor       = "ticketarmor"
	pepperStrengthenKey     = "strengthenkey"
	pepperReplyKey          = "replykey"
	pepperClientChallenge   = "clientchallengearmor"
	pepperKDCChallenge      = "kdcchallengearmor"
	pepperChallengeLongTerm = "challengelongterm"
)

// ASVS v5.0.0-16.3.4 (L2 / PARTIAL): failures are only logged if the application gives a logger, such as with
// service.Logger.
var discardLogger = log.New(io.Discard, "", 0)
