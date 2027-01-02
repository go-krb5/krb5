// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package keyusage

// Key usage numbers.
//
// RFC6113 §6.2 (INFO / FULL): the usages from KEY_USAGE_FAST_REQ_CHKSUM to KEY_USAGE_ENC_CHALLENGE_KDC have their
// numbers.
// RFC9588 §11 (INFO / FULL): KEY_USAGE_SPAKE has its number.
// RFC6560 §5 (INFO / NONE): there is no constant for KEY_USAGE_OTP_REQUEST, which is 45.
// RFC8062 §7 (INFO / FULL): KEY_USAGE_PA_PKINIT_KX has its number.
// RFC4120 §7.5.1 (INFO / FULL): all key usage numbers of the RFC are there. 16 and 17, which it reserves, are those of
// Microsoft.
const (
	AS_REQ_PA_ENC_TIMESTAMP                        = 1
	KDC_REP_TICKET                                 = 2
	AS_REP_ENCPART                                 = 3
	TGS_REQ_KDC_REQ_BODY_AUTHDATA_SESSION_KEY      = 4
	TGS_REQ_KDC_REQ_BODY_AUTHDATA_SUB_KEY          = 5
	TGS_REQ_PA_TGS_REQ_AP_REQ_AUTHENTICATOR_CHKSUM = 6
	TGS_REQ_PA_TGS_REQ_AP_REQ_AUTHENTICATOR        = 7
	TGS_REP_ENCPART_SESSION_KEY                    = 8
	TGS_REP_ENCPART_AUTHENTICATOR_SUB_KEY          = 9
	AP_REQ_AUTHENTICATOR_CHKSUM                    = 10
	AP_REQ_AUTHENTICATOR                           = 11
	AP_REP_ENCPART                                 = 12
	KRB_PRIV_ENCPART                               = 13
	KRB_CRED_ENCPART                               = 14
	KRB_SAFE_CHKSUM                                = 15
	KERB_NON_KERB_SALT                             = 16
	KERB_NON_KERB_CKSUM_SALT                       = 17

	// 18.  Reserved for future use in Kerberos and related protocols.

	AD_KDC_ISSUED_CHKSUM = 19

	// 20-21.  Reserved for future use in Kerberos and related protocols.

	GSSAPI_ACCEPTOR_SEAL           = 22
	GSSAPI_ACCEPTOR_SIGN           = 23
	GSSAPI_INITIATOR_SEAL          = 24
	GSSAPI_INITIATOR_SIGN          = 25
	PA_S4U_X509_USER_REQUEST       = 26
	PA_S4U_X509_USER_REPLY         = 27
	KEY_USAGE_PA_PKINIT_KX         = 44
	KEY_USAGE_FAST_REQ_CHKSUM      = 50
	KEY_USAGE_FAST_ENC             = 51
	KEY_USAGE_FAST_REP             = 52
	KEY_USAGE_FAST_FINISHED        = 53
	KEY_USAGE_ENC_CHALLENGE_CLIENT = 54
	KEY_USAGE_ENC_CHALLENGE_KDC    = 55
	KEY_USAGE_AS_REQ               = 56

	// RFC7751 §6 (INFO / NONE): there is no constant for the checksum of a Verifier-MAC, which is 64.

	KEY_USAGE_SPAKE = 65

	// 28-511.  Reserved for future use in Kerberos and related protocols.
	// 512-1023.  Reserved for uses internal to a Kerberos implementation.
	// 1024.  Encryption for application use in protocols that do not specify key usage values
	// 1025.  Checksums for application use in protocols that do not specify key usage values
	// 1026-2047.  Reserved for application use.
)
