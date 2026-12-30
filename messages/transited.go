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
// ASVS v5.0.0-6.8.1 (L2 / FULL): only the realms that are named here, and those on the hierarchical path, can vouch for
// users of other realms.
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
// ASVS v5.0.0-6.8.1 (L2 / PARTIAL): the realms are checked unless this is given. An application which gives it lets
// every realm on the way impersonate users of others.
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

// ASVS v5.0.0-6.8.1 (L2 / FULL): a ticket that went through a realm that isn't permitted is refused, unless the KDC of
// the service has checked the realms.
// ASVS v5.0.0-16.5.3 (L2 / FULL): a list of realms that cannot be understood is refused.
// MS-KILE §3.1.5.4 (MUST / NONE): TRANSITED-POLICY-CHECKED is not ignored. Without it the realms are checked, as RFC
// 4120 requires.
func (t *Ticket) verifyTransited(o *verifyOptions) error {
	part := &t.DecryptedEncPart

	// RFC8062 §4.3 (INFO / NONE): any realm on the way is allowed for a client of the anonymous realm. It is treated
	// like any other here, so its ticket can be refused.
	// RFC4120 §2.7 (MUST / FULL): the realms are checked unless the KDC has set TRANSITED-POLICY-CHECKED.
	// AcceptUncheckedTransitedRealms turns this off.
	// RFC4120 §5.3 (MAY / FULL): the realms are not checked again when the KDC has set the flag.
	if o.acceptUncheckedTransitedRealms || len(part.Transited.Contents) == 0 ||
		types.IsFlagSet(&part.Flags, flags.TransitedPolicyChecked) {
		// Without contents there is no realm between those of the client and the service, which share a key.
		return nil
	}

	refuse := func(reason string) error {
		return NewKRBError(t.SName, t.Realm, errorcode.KRB_AP_PATH_NOT_ACCEPTED, reason)
	}

	// RFC4120 §8.1 (MUST / FULL): DOMAIN-X500-COMPRESS is supported, and any other encoding is refused.
	if part.Transited.TRType != trtype.DOMAIN_X500_COMPRESS {
		return refuse(fmt.Sprintf("the realms transited are in an encoding of type %d, which is not supported", part.Transited.TRType))
	}

	realms, err := expandTransited(string(part.Transited.Contents), part.CRealm, t.Realm)
	if err != nil {
		return refuse(fmt.Sprintf("the realms transited are not valid: %v", err))
	}

	path := realmPath(part.CRealm, t.Realm)

	// RFC4120 §1.2 (SHOULD / FULL): a service checks the realms that the client was authenticated through.
	// RFC4120 §2.7 (SHOULD / FULL): only the realms on the hierarchical path and those of PermitTransitedRealms are
	// trusted.
	// RFC4120 §2.7 (MUST / FULL): a ticket that came through any other realm is refused.
	for _, r := range realms {
		// RFC6111 §3.2 (MUST / FULL): a well-known realm in the path is refused like any other that is not expected
		// there, unless the application permits it by name.
		if r != part.CRealm && r != t.Realm && !slices.Contains(path, r) && !slices.Contains(o.permittedRealms, r) {
			return refuse(fmt.Sprintf("the client was authenticated through the realm %q, which is not permitted", r))
		}
	}

	return nil
}

func expandTransited(contents, crealm, srealm string) (realms []string, err error) {
	// ASVS v5.0.0-2.2.1 (L1 / FULL): a list that is too long is refused.
	// ASVS v5.0.0-15.2.2 (L2 / FULL): the length is limited before the names are expanded.
	if len(contents) > maxTransitedLength {
		return nil, errors.New("the field is too long")
	}

	fields, err := splitTransited(contents)
	if err != nil {
		return nil, err
	}

	// A name can be relative to the one before it, of which there is none for the first. A null subfield stands for all
	// realms between its neighbors, where the client's realm comes before the first and the server's after the last.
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
		// RFC4120 §3.3.3.2 (INFO / FULL): an empty subfield stands for all the realms between its neighbors.
		if f.name == "" {
			null = true
			continue
		}

		name := f.name

		switch {
		// RFC4120 §3.3.3.2 (INFO / FULL): a name that ends with a period goes before the one in front of it, and one
		// that begins with a slash goes after it.
		case f.prepend:
			name += prev
		case f.append:
			name = prev + name
		}

		if err = add(name); err != nil {
			return nil, err
		}

		// ASVS v5.0.0-2.2.1 (L1 / FULL): a name that is put together from others has the same limit.
		// ASVS v5.0.0-15.2.2 (L2 / FULL): relative names cannot grow without a limit.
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
		// RFC4120 §3.3.3.2 (MUST / FULL): a character after a backslash is part of the name.
		case c == '\\':
			quoted = true
		case c == ',':
			end()
		// RFC4120 §3.3.3.2 (SHOULD / FULL): a name that has a space before its slash stands by itself.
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

func realmsBetween(a, b string) (path []string, ok bool) {
	above := realmAncestors(b)

	if !slices.ContainsFunc(realmAncestors(a), func(r string) bool { return slices.Contains(above, r) }) {
		return nil, false
	}

	return realmPath(a, b), true
}

func realmAncestors(realm string) (realms []string) {
	before, _, x500 := strings.Cut(realm, "=")
	// RFC4120 §8.1 (MUST / FULL): hierarchical realms are understood in the style of domains and of X.500 names.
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
