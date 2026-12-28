// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package crypto

// etypeIDCustom is an ID from the unassigned range, used to prove an application can register an implementation of an
// encryption type this library does not know about.
const etypeIDCustom int32 = 4096

const (
	s2kPassword = "passwordvalue"
	s2kSalt     = "TEST.GOKRB5testuser"
	s2kRealm    = "TEST.GOKRB5"
	s2kUser     = "testuser"
)
