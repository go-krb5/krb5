// SPDX-FileCopyrightText: 2019 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package spnego implements the Simple and Protected GSSAPI Negotiation Mechanism for Kerberos authentication.
//
// # Credential Delegation
//
// A client can forward a ticket-granting ticket to the service it authenticates to, as RFC 4121 Section 4.1.1 describes.
// The service can then act as the client, with complete use of its identity, so only delegate to services which you trust
// with that. Ask for it with [Delegation]:
//
//	s := spnego.SPNEGOClient(cl, spn, spnego.Delegation())
//
// The ticket-granting ticket of the client has to be forwardable. Set forwardable = true in the libdefaults section of
// krb5.conf before the login, as the default is false. Without it, the error matches client.ErrNotForwardable.
//
// [NewKRB5TokenAPREQ] takes the flags of the GSS-API instead. With gssapi.ContextFlagDeleg the client always delegates.
// With gssapi.ContextFlagDelegPolicy it only does if the KDC marked the ticket for the service with OK-AS-DELEGATE, which
// Active Directory does for accounts that are trusted for delegation. For a service in another realm, the cross-realm
// tickets on the way to it have to be marked too. If both are set, the policy decides. A ticket which isn't in the cache
// of the client counts as not marked. Nothing reports whether the ticket was forwarded, as there is no
// equivalent of the ret_flags of the GSS-API.
//
// The forwarded ticket is for one service and isn't cached, so each token takes one more exchange with the KDC. For the
// SPNEGO HTTP client that is one for each request.
//
// The service finds the ticket in the credentials that service.VerifyAPREQ returns, which are also those in the context of
// a request. Here conf is the configuration for the KDC of the client:
//
//	if cc, ok := creds.DelegatedCredentials(); ok {
//		delegated, err := client.NewFromCCache(cc, conf)
//		if err != nil {
//			return err
//		}
//
//		// Act as the client with delegated.
//	}
//
// The client chose the name of the principal in that cache, and nothing compares it with the name in creds, which is from
// the KDC. Compare them if you authorize with one and then act with the other. See
// credentials.Credentials.SetDelegatedCredentials.
package spnego
