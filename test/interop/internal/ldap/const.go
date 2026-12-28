// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package ldap

const (
	// Base is the name of the entry that the tests look for.
	Base = "dc=interop,dc=test"

	// ServicePrincipal is the name of the directory in every realm.
	ServicePrincipal = "ldap/web.interop.test"

	// SASLBindInProgress is the result code of RFC 4511 Section 4.2.2 for a bind that needs another request.
	SASLBindInProgress = 14
)
