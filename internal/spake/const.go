// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package spake

// Edwards25519 is the group that every implementation has.
//
// RFC9588 §12.2.2.1 (INFO / FULL): the group is 1, with these constants M and N, multipliers of 32 octets and SHA-256.
const Edwards25519 Group = 1

const (
	nameEdwards25519 = "edwards25519"

	constantM = "\xd0\x48\x03\x2c\x6e\xa0\xb6\xd6\x97\xdd\xc2\xe8\x6b\xda\x85\xa3\x3a\xda\xc9\x20\xf1\xbf\x18\xe1\xb0\xc6\xd1\x66\xa5\xce\xcd\xaf"
	constantN = "\xd3\xbf\xb5\x18\xf4\x4f\x34\x30\xf2\x9d\x0c\x92\xaf\x50\x38\x65\xa1\xed\x32\x81\xdc\x69\xb3\x5d\xd8\x68\xba\x85\xf8\x86\xc4\xab"

	multiplierSize = 32
)

const (
	tagSupport   = 0
	tagChallenge = 1
	tagResponse  = 2
)

// RFC9588 §12.1.2 (INFO / FULL): SF-NONE is 1.
const factorNone = 1

const (
	keyReply  = 0
	keyFactor = 1
)

const (
	pepperSecret = "SPAKEsecret"
	pepperKey    = "SPAKEkey"

	pepperReplyKey     = "SPAKE"
	pepperIntermediate = "keyderiv"
)
