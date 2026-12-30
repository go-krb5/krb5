// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package asn1apptag

// ASN1 application tag numbers.
//
// RFC4120 §5.10 (INFO / FULL): the application tags are those of the RFC. The reserved ones, 16 and 17, are left out.
const (
	Ticket         = 1
	Authenticator  = 2
	EncTicketPart  = 3
	ASREQ          = 10
	TGSREQ         = 12
	ASREP          = 11
	TGSREP         = 13
	APREQ          = 14
	APREP          = 15
	KRBSafe        = 20
	KRBPriv        = 21
	KRBCred        = 22
	EncASRepPart   = 25
	EncTGSRepPart  = 26
	EncAPRepPart   = 27
	EncKrbPrivPart = 28
	EncKrbCredPart = 29
	KRBError       = 30
)
