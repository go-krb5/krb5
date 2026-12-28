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

const (
	testAuthorizationDataValue       = "foobar"
	testCiphertext                   = "krbASN.1 test message"
	testEType                  int32 = 0
	testPADataValue                  = "pa-data"
	athenaRealm                      = "ATHENA.MIT.EDU"
	testTime                         = "19940610060317"
	testTimeFormat                   = "20060102150405"
)

var testPrincipalName = []string{"hftsai", "extra"}
