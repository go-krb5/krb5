// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package types

const testPAForUserName = "alice"

const (
	quotingRealm    = "KRBTEST.COM"
	quotingUser     = "user"
	quotingA        = "a"
	quotingUnpaired = `a\`
	quotingQuotedX  = `a\x`
	quotingHost     = "host.example.com"
	quotingTGS      = "krbtgt"
	quotingWellKnow = "WELLKNOWN"
)
