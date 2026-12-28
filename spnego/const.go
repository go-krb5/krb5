// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2019 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package spnego

import (
	"net"

	"github.com/go-krb5/krb5/client"
)

// DefaultMaxRedirects is the number of redirects the SPNEGO client will follow when no other limit is configured.
//
// ASVS v5.0.0-15.2.2: A server cannot have the client follow redirects forever.
const DefaultMaxRedirects = 10

const (
	credentialsKey = "github.com/go-krb5/krb5/spnego/credentials"

	// spnegoNegTokenRespKRBAcceptCompleted - The response on successful authentication always has this header. Capturing as const so we don't have marshaling and encoding overhead.
	spnegoNegTokenRespKRBAcceptCompleted = "Negotiate oRQwEqADCgEAoQsGCSqGSIb3EgECAg=="

	// spnegoNegTokenRespReject - The response on a failed authentication always has this rejection header. Capturing as const so we don't have marshaling and encoding overhead.
	spnegoNegTokenRespReject = "Negotiate oQcwBaADCgEC"

	// spnegoNegTokenRespIncompleteKRB5 - Response token specifying incomplete context and KRB5 as the supported mechtype.
	spnegoNegTokenRespIncompleteKRB5 = "Negotiate oRQwEqADCgEBoQsGCSqGSIb3EgECAg=="

	// HTTPHeaderAuthRequest is the header that will hold authn/z information.
	HTTPHeaderAuthRequest = "Authorization"

	// HTTPHeaderAuthResponse is the header that will hold SPNEGO data from the server.
	HTTPHeaderAuthResponse = "WWW-Authenticate"

	// HTTPHeaderAuthResponseValueKey is the key in the auth header for SPNEGO.
	HTTPHeaderAuthResponseValueKey = "Negotiate"

	// UnauthorizedMsg is the message returned in the body when authentication fails.
	UnauthorizedMsg = "Unauthorised.\n"
)

// MaxNegotiationLegs bounds the number of SPNEGO tokens the client will send in answer to one request. RFC 4178
// negotiations with the Kerberos mechanism take one leg, or two when the target asks to continue, so the bound is
// slack; it is there because a target that keeps challenging would otherwise keep the client answering forever.
//
// ASVS v5.0.0-15.2.2: A server cannot keep the client answering challenges forever.
const MaxNegotiationLegs = 4

// GSSAPI KRB5 MechToken IDs.
const (
	TOK_ID_KRB_AP_REQ = "0100"
	TOK_ID_KRB_AP_REP = "0200"
	TOK_ID_KRB_ERROR  = "0300"
)

var lookupCNAME = net.LookupCNAME

var probeServiceTicket = func(cl *client.Client, spn string) error {
	_, _, err := cl.GetServiceTicket(spn)

	return err
}
