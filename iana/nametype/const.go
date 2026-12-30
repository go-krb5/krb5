// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package nametype

// Kerberos name type IDs.
//
// RFC4120 §7.5.8 (INFO / FULL): the name types are those of the RFC.
// RFC6806 §5 (INFO / PARTIAL): NT-ENTERPRISE is there for an application that builds the name itself. The constructors
// of a client always give the user name NT-PRINCIPAL.
const (
	// KRB_NT_UNKNOWN: Name type not known.
	KRB_NT_UNKNOWN int32 = 0

	// KRB_NT_PRINCIPAL: Just the name of the principal as in DCE,  or for users.
	KRB_NT_PRINCIPAL int32 = 1

	// KRB_NT_SRV_INST: Service and other unique instance (krbtgt).
	KRB_NT_SRV_INST int32 = 2

	// KRB_NT_SRV_HST: Service with host name as instance (telnet, rcommands).
	KRB_NT_SRV_HST int32 = 3

	// KRB_NT_SRV_XHST: Service with host as remaining components.
	KRB_NT_SRV_XHST int32 = 4

	// KRB_NT_UID: Unique ID.
	KRB_NT_UID int32 = 5

	// KRB_NT_X500_PRINCIPAL: Encoded X.509 Distinguished name [RFC2253].
	KRB_NT_X500_PRINCIPAL int32 = 6

	// KRB_NT_SMTP_NAME: Name in form of SMTP email name (e.g., user@example.com).
	KRB_NT_SMTP_NAME int32 = 7

	// KRB_NT_ENTERPRISE: Enterprise name; may be mapped to principal name.
	KRB_NT_ENTERPRISE int32 = 10

	// KRB_NT_WELLKNOWN: Well-known principal name, such as WELLKNOWN/ANONYMOUS; RFC 6111 Section 3.1.
	//
	// RFC8062 §3 (INFO / PARTIAL): this is the type of the anonymous principal. There are no constants for its name or
	// for the anonymous realm, WELLKNOWN:ANONYMOUS.
	KRB_NT_WELLKNOWN int32 = 11
)
