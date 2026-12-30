// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package gssapi

import (
	"context"
	"fmt"

	"github.com/go-krb5/x/encoding/asn1"
)

// ContextToken is an interface for a GSS-API context token.
type ContextToken interface {
	Marshal() ([]byte, error)
	Unmarshal(b []byte) error
	Verify() (bool, Status)
	Context() context.Context
}

/*
CREDENTIAL MANAGEMENT

GSS_Acquire_cred             acquire credentials for use
GSS_Release_cred             release credentials after use
GSS_Inquire_cred             display information about credentials
GSS_Add_cred                 construct credentials incrementally
GSS_Inquire_cred_by_mech     display per-mechanism credential information

CONTEXT-LEVEL CALLS

GSS_Init_sec_context         initiate outbound security context
GSS_Accept_sec_context       accept inbound security context
GSS_Delete_sec_context       flush context when no longer needed
GSS_Process_context_token    process received control token on context
GSS_Context_time             indicate validity time remaining on context
GSS_Inquire_context          display information about context
GSS_Wrap_size_limit          determine GSS_Wrap token size limit
GSS_Export_sec_context       transfer context to other process
GSS_Import_sec_context       import transferred context

PER-MESSAGE CALLS

GSS_GetMIC                   apply integrity check, receive as token separate from message
GSS_VerifyMIC                validate integrity check token along with message
GSS_Wrap                     sign, optionally encrypt, encapsulate
GSS_Unwrap                   decapsulate, decrypt if needed, validate integrity check

SUPPORT CALLS

GSS_Display_status           translate status codes to printable form
GSS_Indicate_mechs           indicate mech_types supported on local system
GSS_Compare_name             compare two names for equality
GSS_Display_name             translate name to printable form
GSS_Import_name              convert printable name to normalized form
GSS_Release_name             free storage of normalized-form name
GSS_Release_buffer           free storage of general GSS-allocated object
GSS_Release_OID_set          free storage of OID set object
GSS_Create_empty_OID_set     create empty OID set
GSS_Add_OID_set_member       add member to OID set
GSS_Test_OID_set_member      test if OID is member of OID set
GSS_Inquire_names_for_mech   indicate name types supported by mechanism
GSS_Inquire_mechs_for_name   indicates mechanisms supporting name type
GSS_Canonicalize_name        translate name to per-mechanism form
GSS_Export_name              externalize per-mechanism name
GSS_Duplicate_name           duplicate name object.
*/

// Mechanism is the GSS-API interface for authentication mechanisms.
//
// RFC2743 §2 (INFO / PARTIAL): only some of the calls are here, and no type of this library implements them all.
type Mechanism interface {
	OID() asn1.ObjectIdentifier
	// acquire credentials for use (eg. AS exchange for KRB5).
	AcquireCred() error

	// initiate outbound security context (eg TGS exchange builds AP_REQ to go into ContextToken to send to service).
	InitSecContext() (ContextToken, error)

	// service verifies the token server side to establish a context.
	AcceptSecContext(ct ContextToken) (bool, context.Context, Status)

	// apply integrity check, receive as token separate from message.
	MIC() MICToken

	// validate integrity check token along with message.
	VerifyMIC(mt MICToken) (bool, error)

	// sign, optionally encrypt, encapsulate.
	Wrap(msg []byte) WrapToken

	// decapsulate, decrypt if needed, validate integrity check.
	Unwrap(wt WrapToken) []byte
}

// OIDName is the type for defined GSS-API OIDs.
type OIDName string

// GSS-API OID names.
const (
	// GSS-API OID names.

	OIDKRB5 OIDName = "KRB5"

	OIDMSLegacyKRB5 OIDName = "MSLegacyKRB5"

	OIDSPNEGO OIDName = "SPNEGO"

	// OIDGSSIAKerb indicates the client cannot get a service ticket and asks the server to serve as an intermediate to the target KDC. http://k5wiki.kerberos.org/wiki/Projects/IAKERB#IAKERB_mech
	OIDGSSIAKerb OIDName = "GSSIAKerb"
)

// OID returns the OID for the provided OID name.
//
// RFC2743 §1.1.4 (INFO / FULL): a mechanism is identified by its object identifier.
func (o OIDName) OID() asn1.ObjectIdentifier {
	switch o {
	// MS-SPNG §1.9.1 (INFO / PARTIAL): this is the OID of SPNEGO. There are none for Negotiate Late Fallback and its
	// delimiters.
	case OIDSPNEGO:
		return asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 2}
	// RFC1964 §1 (INFO / FULL): this is the identifier of the standard, not the earlier experimental one.
	case OIDKRB5:
		return asn1.ObjectIdentifier{1, 2, 840, 113554, 1, 2, 2}
	case OIDMSLegacyKRB5:
		return asn1.ObjectIdentifier{1, 2, 840, 48018, 1, 2, 2}
	case OIDGSSIAKerb:
		return asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 5}
	}

	return asn1.ObjectIdentifier{}
}

// Status is the GSS-API status and implements the error interface.
type Status struct {
	Code    int
	Message string
}

// Error returns the Status description.
//
// RFC2743 §2.4.1 (INFO / PARTIAL): the major status is translated to text. There is no minor status to translate.
func (s Status) Error() string {
	str, ok := statusDescriptions[s.Code]
	if !ok {
		str = "unknown GSS-API error status"
	}

	if s.Message != "" {
		return fmt.Sprintf("%s: %s", str, s.Message)
	}

	return str
}
