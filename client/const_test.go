// SPDX-FileCopyrightText: 2019 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2020 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package client

const (
	kdcSalt   = "TEST.GOKRB5hostweb.test.gokrb5"
	bogusSalt = "EVIL.GOKRB5chosen"
	asRealm   = "TEST.GOKRB5"
	asUser    = "testuser"
	asPass    = "passwordvalue"
)

const (
	attackerRealm = "EVIL.GOKRB5"
	aes256Salt    = "TEST.GOKRB5aes256salt"
	keptSalt      = "TEST.GOKRB5keptsalt"
)

// allocationCeiling bounds what the tests below accept as "did not allocate the declared length".
//
// runtime.MemStats.TotalAlloc counts the whole process, so a parallel test allocating at the same moment is
// included and a tight bound is flaky. The values being defended against are 512MiB and 2GiB, while the noise from
// neighbouring tests is single digit megabytes, so a ceiling between the two discriminates reliably.
const allocationCeiling = 64 << 20

const (
	s4uRealm      = "TEST.GOKRB5"
	s4uService    = "HTTP/front.test.gokrb5"
	s4uTarget     = "HTTP/back.test.gokrb5"
	s4uUser       = "alice"
	s4uKrbtgt     = "krbtgt"
	s4uServiceKey = "service key"
)

const sessionTestRealm = "TEST.GOKRB5"

const u2uReferralRealm = "OTHER.EXAMPLE"

const loopingRealm = "LOOP.EXAMPLE"
