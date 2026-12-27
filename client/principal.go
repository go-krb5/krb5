// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"slices"

	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
)

// principal is a principal name with its realm.
type principal struct {
	name  types.PrincipalName
	realm string
}

func (p principal) equal(o principal) bool {
	return p.realm == o.realm && p.name.Equal(o.name)
}

// canonicalPrincipal records the name that the KDC issues tickets under for one that was asked for.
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

	if c := cl.canonical.Load(); c != nil && c.requested.equal(requested) {
		return c.canonical
	}

	return requested
}

// setPrincipal records the name that the KDC issued a ticket under. The tickets of an earlier login under another name are
// dropped, since an authenticator with the new name doesn't match them.
func (cl *Client) setPrincipal(rep messages.ASRep) {
	p := principal{name: rep.CName, realm: rep.CRealm}

	before := cl.canonical.Swap(&canonicalPrincipal{
		requested: principal{name: cl.Credentials.CName(), realm: cl.Credentials.Domain()},
		canonical: p,
	})

	if before != nil && !before.canonical.equal(p) {
		// ASVS v5.0.0-7.2.4, v5.0.0-7.4.1: The sessions of an earlier identity are ended when a login has another one.
		cl.sessions.destroy()
		cl.cache.clear()
	}
}

// home returns the client's principal once there is a ticket granting ticket for its realm. Until the KDC has answered,
// the realm is only the one that was asked.
func (cl *Client) home() (principal, error) {
	// The first login comes before the realm is looked at, as it can change that.
	if _, ok := cl.sessions.get(cl.principal().realm); !ok {
		if err := cl.Login(); err != nil {
			return principal{}, err
		}
	}

	if err := cl.ensureValidSession(cl.principal().realm); err != nil {
		return principal{}, err
	}

	return cl.principal(), nil
}
