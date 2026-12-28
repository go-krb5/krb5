// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package messages

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/go-krb5/krb5/iana/errorcode"
	"github.com/go-krb5/krb5/iana/flags"
	"github.com/go-krb5/krb5/iana/trtype"
	"github.com/go-krb5/krb5/types"
)

// PermitTransitedRealms names realms that a client may have been authenticated through, in addition to those on the
// hierarchical path between its realm and that of the service.
//
// RFC 4120 Section 2.7: "Application servers MUST either do the transited-realm checks themselves or reject cross-realm
// tickets without TRANSITED-POLICY-CHECKED set", https://www.rfc-editor.org/rfc/rfc4120#section-2.7. Verify checks the
// realms of a ticket without that flag, and refuses one that went through any other realm with KRB_AP_PATH_NOT_ACCEPTED.
//
// ASVS v5.0.0-6.8.1: Realms that may vouch for users of others have to be listed.
func PermitTransitedRealms(realms ...string) VerifyOption {
	return func(o *verifyOptions) {
		o.permittedRealms = append(o.permittedRealms, realms...)
	}
}

// AcceptUncheckedTransitedRealms accepts tickets whatever realms the client was authenticated through, even though
// neither the KDC nor this library checked them. Prefer PermitTransitedRealms, which names the realms to trust.
//
// This is an interoperability option, not part of the specification, which requires the check in RFC 4120 Section 2.7:
// https://www.rfc-editor.org/rfc/rfc4120#section-2.7
//
// WARNING: every KDC on the way can claim to have authenticated any principal of the realms behind it. With this set, a
// realm that is trusted for its own principals only can impersonate those of others.
//
// MISS ASVS v5.0.0-6.8.1: A user should not be spoofed by another identity provider. An application that uses this
// option lets every realm on the way do so.
func AcceptUncheckedTransitedRealms() VerifyOption {
	return func(o *verifyOptions) {
		o.acceptUncheckedTransitedRealms = true
	}
}

// VerifyTransited checks the realms that the client of a decrypted ticket was authenticated through, unless the KDC of
// the service's realm has. APReq.Verify does this too, so it is only for a service that gets a ticket in another way. Of
// the options, those about realms apply.
//
// RFC 4120 Section 2.7: https://www.rfc-editor.org/rfc/rfc4120#section-2.7
func (t *Ticket) VerifyTransited(opts ...VerifyOption) error {
	if len(t.DecryptedEncPart.Key.KeyValue) == 0 {
		return errors.New("the ticket has not been decrypted, so the realms transited are not known")
	}

	var o verifyOptions

	for _, opt := range opts {
		opt(&o)
	}

	return t.verifyTransited(&o)
}

// ASVS v5.0.0-6.8.1, v5.0.0-16.5.3: A ticket with a realm in between that isn't permitted, or that cannot be
// understood, is refused.
func (t *Ticket) verifyTransited(o *verifyOptions) error {
	part := &t.DecryptedEncPart

	if o.acceptUncheckedTransitedRealms || len(part.Transited.Contents) == 0 ||
		types.IsFlagSet(&part.Flags, flags.TransitedPolicyChecked) {
		// Without contents there is no realm between those of the client and the service, which share a key.
		return nil
	}

	refuse := func(reason string) error {
		return NewKRBError(t.SName, t.Realm, errorcode.KRB_AP_PATH_NOT_ACCEPTED, reason)
	}

	if part.Transited.TRType != trtype.DOMAIN_X500_COMPRESS {
		return refuse(fmt.Sprintf("the realms transited are in an encoding of type %d, which is not supported", part.Transited.TRType))
	}

	realms, err := expandTransited(string(part.Transited.Contents), part.CRealm, t.Realm)
	if err != nil {
		return refuse(fmt.Sprintf("the realms transited are not valid: %v", err))
	}

	path := realmPath(part.CRealm, t.Realm)

	for _, r := range realms {
		if r != part.CRealm && r != t.Realm && !slices.Contains(path, r) && !slices.Contains(o.permittedRealms, r) {
			return refuse(fmt.Sprintf("the client was authenticated through the realm %q, which is not permitted", r))
		}
	}

	return nil
}

// expandTransited returns the realms in the contents of a DOMAIN-X500-COMPRESS transited field, RFC 4120 Section
// 3.3.3.2: https://www.rfc-editor.org/rfc/rfc4120#section-3.3.3.2
func expandTransited(contents, crealm, srealm string) (realms []string, err error) {
	// ASVS v5.0.0-2.2.1, v5.0.0-15.2.2: The length of the input is limited before it is expanded.
	if len(contents) > maxTransitedLength {
		return nil, errors.New("the field is too long")
	}

	fields, err := splitTransited(contents)
	if err != nil {
		return nil, err
	}

	// A name can be relative to the one before it, of which there is none for the first. A null subfield stands for all
	// realms between its neighbours, where the client's realm comes before the first and the server's after the last.
	var prev string

	from, null := crealm, false

	add := func(to string) error {
		if null {
			between, ok := realmsBetween(from, to)
			if !ok {
				return fmt.Errorf("it leaves out the realms between %q and %q, which have no common hierarchy", from, to)
			}

			realms = append(realms, between...)
		}

		from, null = to, false

		return nil
	}

	for _, f := range fields {
		if f.name == "" {
			null = true
			continue
		}

		name := f.name

		switch {
		case f.prepend:
			name += prev
		case f.append:
			name = prev + name
		}

		if err = add(name); err != nil {
			return nil, err
		}

		// ASVS v5.0.0-2.2.1, v5.0.0-15.2.2: A name that is put together from others is limited as well.
		if len(name) > maxTransitedLength {
			return nil, errors.New("a realm name is too long")
		}

		realms, prev = append(realms, name), name
	}

	if err = add(srealm); err != nil {
		return nil, err
	}

	return realms, nil
}

type transitedField struct {
	name string
	// prepend is set when the name ends in a "." that is not quoted, and goes before the previous one.
	prepend bool
	// append is set when the name begins with a "/", and goes after the previous one.
	append bool
}

func splitTransited(contents string) (fields []transitedField, err error) {
	var (
		name           strings.Builder
		quoted, spaced bool
		lastQuoted     bool
	)

	end := func() {
		s := name.String()
		fields = append(fields, transitedField{
			name:    s,
			prepend: strings.HasSuffix(s, ".") && !lastQuoted,
			append:  strings.HasPrefix(s, "/") && !spaced,
		})

		name.Reset()

		spaced, lastQuoted = false, false
	}

	for i := range len(contents) {
		c := contents[i]

		switch {
		case quoted:
			name.WriteByte(c)

			quoted, lastQuoted = false, true
		case c == '\\':
			quoted = true
		case c == ',':
			end()
		case c == ' ' && name.Len() == 0:
			// A leading space keeps a name that begins with a "/" from being taken as relative.
			spaced = true
		default:
			name.WriteByte(c)

			lastQuoted = false
		}
	}

	if quoted {
		return nil, errors.New("it ends in a quoting character")
	}

	end()

	return fields, nil
}

// realmPath returns the realms on the hierarchical path between two realms, without the two: from the client's realm up
// to the closest one they have in common, and from there down to the server's.
func realmPath(crealm, srealm string) (path []string) {
	up, down := realmAncestors(crealm), realmAncestors(srealm)

	for _, r := range up {
		if i := slices.Index(down, r); i >= 0 {
			down = down[:i+1]
			slices.Reverse(down)

			return without(append(path, down...), crealm, srealm)
		}

		path = append(path, r)
	}

	return nil
}

// realmsBetween returns the realms on the hierarchical path between two, and whether they have a common hierarchy.
func realmsBetween(a, b string) (path []string, ok bool) {
	above := realmAncestors(b)

	if !slices.ContainsFunc(realmAncestors(a), func(r string) bool { return slices.Contains(above, r) }) {
		return nil, false
	}

	return realmPath(a, b), true
}

// realmAncestors returns the realm and those above it in the hierarchy of its name, which is either of the domain style
// (ATHENA.MIT.EDU is below MIT.EDU) or of the X.500 style (/COM/HP is below /COM, and C=US/O=OSF below C=US). RFC 4120
// Section 6.1 has an "=" in the names of the latter, and no ":" before it: https://www.rfc-editor.org/rfc/rfc4120#section-6.1
func realmAncestors(realm string) (realms []string) {
	before, _, x500 := strings.Cut(realm, "=")
	x500 = strings.HasPrefix(realm, "/") || x500 && !strings.Contains(before, ":")

	for realm != "" {
		realms = append(realms, realm)

		if x500 {
			realm = realm[:max(strings.LastIndexByte(realm, '/'), 0)]
			continue
		}

		_, realm, _ = strings.Cut(realm, ".")
	}

	return realms
}

func without(realms []string, remove ...string) []string {
	return slices.DeleteFunc(realms, func(r string) bool { return slices.Contains(remove, r) })
}
