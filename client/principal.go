// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"slices"

	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
)

type principal struct {
	name  types.PrincipalName
	realm string
}

func (p principal) equal(o principal) bool {
	return p.realm == o.realm && p.name.Equal(o.name)
}

type canonicalPrincipal struct {
	requested principal
	canonical principal
}

// Principal returns the name and realm of the client as they are in its tickets, which is what an authenticator has to
// name.
//
// They are those of the Credentials unless the KDC changed them when the client logged in. RFC 6806 Section 6 lets it do
// that when canonicalization is requested, and Section 7 lets it refer the client to another realm. The Credentials keep
// the name the client was created with, since that is the one to log in with again:
// https://www.rfc-editor.org/rfc/rfc6806#section-6
func (cl *Client) Principal() (cname types.PrincipalName, realm string) {
	p := cl.principal()

	return types.PrincipalName{NameType: p.name.NameType, NameString: slices.Clone(p.name.NameString)}, p.realm
}

func (cl *Client) principal() principal {
	requested := principal{name: cl.Credentials.CName(), realm: cl.Credentials.Domain()}

	// RFC6806 §13 (MUST / FULL): an authenticator names the client as its tickets do.
	if c := cl.canonical.Load(); c != nil && c.requested.equal(requested) {
		return c.canonical
	}

	return requested
}

// The realm whose KDC the client logs in to, which that of an anonymous client doesn't name.
func (cl *Client) homeRealm() string {
	if cl.anonymous || cl.cacheRealm != "" {
		return cl.loginRealm()
	}

	return cl.principal().realm
}

// The realm whose KDC the client asks first, which can refer it to another.
func (cl *Client) loginRealm() string {
	if cl.cacheRealm != "" {
		return cl.cacheRealm
	}

	return cl.Credentials.Domain()
}

func (cl *Client) setPrincipal(rep messages.ASRep) {
	// RFC8062 §4.1 (MUST / FULL): the name and realm in the reply are used for later requests.
	p := principal{name: rep.CName, realm: rep.CRealm}

	before := cl.canonical.Swap(&canonicalPrincipal{
		requested: principal{name: cl.Credentials.CName(), realm: cl.Credentials.Domain()},
		canonical: p,
	})

	if before != nil && !before.canonical.equal(p) {
		// ASVS v5.0.0-7.2.4 (L1 / FULL): a login as another principal ends the sessions of the earlier one.
		cl.sessions.destroy()
		cl.cache.clear()
	}
}

func (cl *Client) home() (principal, error) {
	// The first login comes before the realm is looked at, as it can change that.
	if _, ok := cl.sessions.get(cl.homeRealm()); !ok {
		if err := cl.Login(); err != nil {
			return principal{}, err
		}
	}

	if err := cl.ensureValidSession(cl.homeRealm()); err != nil {
		return principal{}, err
	}

	return cl.principal(), nil
}
