// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package adtype

// Authenticator type IDs.
//
// RFC4556 §3.1.3 (INFO / FULL): ADInitialVerifiedCAs has the number of AD_INITIAL_VERIFIED_CAS.
// RFC6113 §6.3 (INFO / FULL): the types from ADAuthenticationStrength to ADFXFastUsed have their numbers.
// RFC7751 §6 (INFO / FULL): ADCAMMAC has the number of AD-CAMMAC.
// RFC8129 §4 (INFO / FULL): ADAuthenticationIndicator has the number of AD-AUTHENTICATION-INDICATOR.
// RFC4120 §7.5.4 (INFO / FULL): the authorization data types are those of the RFC, with later ones added.
const (
	ADIfRelevant                  int32 = 1
	ADIntendedForServer           int32 = 2
	ADIntendedForApplicationClass int32 = 3
	ADKDCIssued                   int32 = 4
	ADAndOr                       int32 = 5
	ADMandatoryTicketExtensions   int32 = 6
	ADInTicketExtensions          int32 = 7
	ADMandatoryForKDC             int32 = 8
	ADInitialVerifiedCAs          int32 = 9
	OSFDCE                        int32 = 64
	SESAME                        int32 = 65
	ADOSFDCEPKICertID             int32 = 66
	ADAuthenticationStrength      int32 = 70
	ADFXFastArmor                 int32 = 71
	ADFXFastUsed                  int32 = 72
	ADCAMMAC                      int32 = 96
	ADAuthenticationIndicator     int32 = 97
	ADWin2KPAC                    int32 = 128
	ADEtypeNegotiation            int32 = 129
	// Reserved values                   10-63.

	// ADAuthDataAPOptions carries the KILE AP options of MS-KILE Section 2.2.5. A client that expects its
	// applications to supply channel bindings sends it inside the first AD-IF-RELEVANT element of the AP-REQ
	// authenticator, per MS-KILE Section 3.2.5.2. It is a Microsoft assignment, not an IANA one.
	ADAuthDataAPOptions int32 = 143
)
