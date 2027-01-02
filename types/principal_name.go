// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package types

import (
	"errors"
	"strings"

	"github.com/go-krb5/krb5/iana/nametype"
)

// Reference: https://www.ietf.org/rfc/rfc4120.txt
// Section: 5.2.2.

// PrincipalName implements RFC 4120 type: https://tools.ietf.org/html/rfc4120#section-5.2.2
type PrincipalName struct {
	NameType   int32    `asn1:"explicit,tag:0"`
	NameString []string `asn1:"general,explicit,tag:1"`
}

// NewServicePrincipalName returns the PrincipalName of the service principal spn, with the name type that RFC 4120
// Section 6.2 has for its form: NT-SRV-HST for a service and the host that it runs on, such as HTTP/www.example.com, and
// NT-SRV-INST when more components follow. A name of one component does not say what it is, and is an NT-PRINCIPAL.
// https://www.rfc-editor.org/rfc/rfc4120#section-6.2
//
// The name type is only a hint, and is not significant when names are compared.
//
// RFC4120 §6.2 (SHOULD / PARTIAL): the name type follows from the number of components. A ticket-granting service such
// as krbtgt/EXAMPLE.COM gets NT-SRV-HST instead of NT-SRV-INST, and NT-SRV-XHST is never chosen.
// RFC4120 §6.2.1 (MUST / NONE): the host name is not changed to lower case but kept as it is given.
// MS-KILE §3.1.5.11 (INFO / FULL): an SPN is split into the class of the service, the host with its port, and the name
// of the service.
func NewServicePrincipalName(spn string) PrincipalName {
	pn := NewPrincipalName(nametype.KRB_NT_PRINCIPAL, spn)

	switch n := len(pn.NameString); {
	case n == 2:
		pn.NameType = nametype.KRB_NT_SRV_HST
	case n > 2:
		pn.NameType = nametype.KRB_NT_SRV_INST
	}

	return pn
}

// NewPrincipalName creates a new PrincipalName from the name type int32 and name string provided.
//
// The name string is read as the components of the RFC 1964 Section 2.1.1 string form: they are separated by "/", and
// a "\" quotes the character after it, so "\/" is a "/" within a component and "\n", "\t", "\b" and "\0" are a
// newline, tab, backspace and null. A "@" is part of the name; ParsePrincipalName reads a string that names a realm.
// A string ending in an unpaired "\", which has no RFC 1964 reading, is split on "/" without unquoting.
func NewPrincipalName(ntype int32, spn string) PrincipalName {
	components, _, err := splitPrincipalName(spn, false)
	if err != nil {
		// ASVS v5.0.0-1.5.3 (L3 / PARTIAL): a name that ends in an unpaired quote is split without unquoting, where
		// ParsePrincipalName refuses it. Use that one for names that aren't trusted.
		// ASVS v5.0.0-2.2.1 (L1 / PARTIAL): a name that isn't valid is used rather than refused. ParsePrincipalName
		// refuses it.
		components = strings.Split(spn, "/")
	}

	return PrincipalName{
		NameType:   ntype,
		NameString: components,
	}
}

// GetSalt returns a salt derived from the PrincipalName.
//
// MS-KILE §3.1.1.2 (INFO / PARTIAL): this is the salt of a user account when the realm is given in upper case. The one
// of a computer account has another form, which is only used when the KDC sends it.
func (pn PrincipalName) GetSalt(realm string) string {
	// RFC4120 §4 (INFO / FULL): the default salt is the realm followed by the components of the name.
	var sb []byte

	sb = append(sb, realm...)
	for _, n := range pn.NameString {
		sb = append(sb, n...)
	}

	return string(sb)
}

// Equal tests if the PrincipalName is equal to the one provided.
//
// ASVS v5.0.0-15.3.5 (L2 / FULL): names are compared exactly and by component, so a "/" within a component doesn't
// match a separator.
//
// RFC2743 §2.4.3 (INFO / PARTIAL): the components are compared, but not the realm. Two anonymous names are equal here,
// where they should never be.
// RFC4120 §5.2.2 (SHOULD / FULL): the name type is only a hint and is not compared.
// RFC4120 §6.2 (SHOULD / FULL): the name type is only a hint and is not compared.
// MS-KILE §3.1.5.7 (MUST / NONE): names are compared with regard to case, as in RFC 4120.
// MS-KILE §3.1.5.7 (MUST / FULL): names are UTF-8 strings, which are not normalized.
// MS-KILE §3.1.5.7 (SHOULD / FULL): names only match when all of their parts do.
func (pn PrincipalName) Equal(n PrincipalName) bool {
	if len(pn.NameString) != len(n.NameString) {
		return false
	}
	//https://tools.ietf.org/html/rfc4120#section-6.2 - the name type is not significant when checking for equivalence
	for i, s := range pn.NameString {
		if n.NameString[i] != s {
			return false
		}
	}

	return true
}

// PrincipalNameString returns the PrincipalName in string form.
//
// The components are joined with "/" and quoted as RFC 1964 Section 2.1.1 describes, so that the string reads back as
// the same components: a "/", "@" or "\" within a component is preceded by a "\", and a newline, tab, backspace or
// null is written as "\n", "\t", "\b" or "\0".
//
// ASVS v5.0.0-1.1.2 (L2 / FULL): the components are quoted as the last step, so the text cannot be read as another
// name.
//
// RFC2743 §2.4.4 (INFO / FULL): a name has a printable form.
func (pn PrincipalName) PrincipalNameString() string {
	var sb strings.Builder

	for i, c := range pn.NameString {
		if i > 0 {
			sb.WriteByte('/')
		}

		quotePrincipalNameComponent(&sb, c)
	}

	return sb.String()
}

// PrincipalNameStringWithRealm returns the PrincipalName and realm in the single string form RFC 1964 Section 2.1.1
// defines, <component>[/<component>...]@<realm>, which ParsePrincipalName reads back as the same name and realm. The
// "@" is written even when realm is "", as MIT krb5 writes it, because a name with no "@" names the local realm rather
// than an empty one; use PrincipalNameString for the name alone.
//
// The components are quoted as PrincipalNameString quotes them, and the realm as RFC 1964 Section 2.1.1 item (2)
// requires: an "@" or "\" within it is preceded by a "\", and a newline, tab or backspace is written as "\n", "\t"
// or "\b". A "/" or null, which the realm may not contain, is quoted in the same way rather than written as is.
// https://www.rfc-editor.org/rfc/rfc1964#section-2.1.1
func (pn PrincipalName) PrincipalNameStringWithRealm(realm string) string {
	var sb strings.Builder

	sb.WriteString(pn.PrincipalNameString())
	sb.WriteByte('@')

	quotePrincipalNameComponent(&sb, realm)

	return sb.String()
}

// ParseSPNString will parse a string in the format <service>/<name>@<realm>
// a PrincipalName type will be returned with the name type set to KRB_NT_PRINCIPAL(1)
// and the realm will be returned as a string. If the "@<realm>" suffix
// is not included in the SPN then the value of realm string returned will be "".
//
// The string is read as ParsePrincipalName reads it, including its quoting and the name types it infers. A string
// that ParsePrincipalName refuses, such as one with a second unquoted "@", is read as it was before quoting was
// supported: the realm is everything after the last "@" and the rest is split on "/". Use ParsePrincipalName to have
// such strings refused.
//
// ASVS v5.0.0-1.5.3 (L3 / PARTIAL): a string that ParsePrincipalName refuses is read in another way here. Use that one
// for names that aren't trusted.
// ASVS v5.0.0-2.2.1 (L1 / PARTIAL): a string that isn't valid is read rather than refused. ParsePrincipalName refuses
// it.
func ParseSPNString(spn string) (pn PrincipalName, realm string) {
	pn, realm, err := ParsePrincipalName(spn)
	if err == nil {
		return pn, realm
	}

	if i := strings.LastIndex(spn, "@"); i >= 0 {
		spn, realm = spn[:i], spn[i+1:]
	}

	return PrincipalName{NameType: nametype.KRB_NT_PRINCIPAL, NameString: strings.Split(spn, "/")}, realm
}

// AnonymousPrincipalName returns WELLKNOWN/ANONYMOUS, the name of every anonymous client.
//
// RFC8062 §3 (INFO / FULL): the anonymous principal has its name and type.
func AnonymousPrincipalName() PrincipalName {
	return PrincipalName{NameType: nametype.KRB_NT_WELLKNOWN, NameString: []string{principalNameWellKnown, principalNameAnonymous}}
}

// IsAnonymous says whether this is the name of an anonymous client, in the anonymous realm or any other.
func (pn PrincipalName) IsAnonymous() bool { return pn.Equal(AnonymousPrincipalName()) }

// ParsePrincipalName parses the single string form of a Kerberos principal name that RFC 1964 Section 2.1.1 defines,
// <component>[/<component>...][@<realm>], and returns the name and the realm. The realm is "" when the string names
// none.
//
// A "\" quotes the character after it: "\/" and "\@" are a "/" and "@" within a component or realm, "\n", "\t",
// "\b" and "\0" are a newline, tab, backspace and null, and any other quoted character stands for itself. A string
// ending in an unpaired "\", one with a second unquoted "@", and one whose realm contains an unquoted "/" or a null
// are refused. A ":" is allowed in the realm, which RFC 1964 forbids, because RFC 4120 Section 6.1 and RFC 6111
// Section 3.1 since defined realm names such as WELLKNOWN:ANONYMOUS that contain one.
//
// The name type is KRB_NT_SRV_INST for a two component name beginning "krbtgt", which RFC 4120 Section 7.3 gives the
// ticket-granting service, KRB_NT_WELLKNOWN for a name of two or more components beginning "WELLKNOWN", which RFC 6111
// Section 3.1 defines, and KRB_NT_PRINCIPAL otherwise.
//
// ASVS v5.0.0-1.1.1 (L2 / FULL): the name is unquoted once, while it is split.
// ASVS v5.0.0-2.2.1 (L1 / FULL): a string whose structure is ambiguous is refused.
//
// RFC2743 §2.4.5 (INFO / PARTIAL): only the printable form of a Kerberos name can be read, not the other name types.
func ParsePrincipalName(s string) (pn PrincipalName, realm string, err error) {
	components, realm, err := splitPrincipalName(s, true)
	if err != nil {
		return PrincipalName{}, "", err
	}

	return PrincipalName{NameType: inferNameType(components), NameString: components}, realm, nil
}

func inferNameType(components []string) int32 {
	switch {
	// RFC4120 §6.2 (SHOULD / PARTIAL): the ticket-granting service has NT-SRV-INST, but every other name of a service
	// is NT-PRINCIPAL here, also one with a host.
	case len(components) == 2 && components[0] == principalNameTGS:
		return nametype.KRB_NT_SRV_INST
	// RFC8062 §6 (MUST / FULL): the anonymous name can be read and written in the syntax of RFC 1964, with any realm.
	// RFC6111 §3.1 (MUST / FULL): only a name with two or more components of which the first is WELLKNOWN gets this
	// type.
	case len(components) >= 2 && components[0] == principalNameWellKnown:
		return nametype.KRB_NT_WELLKNOWN
	default:
		return nametype.KRB_NT_PRINCIPAL
	}
}

// RFC1964 §2.1.1 (INFO / PARTIAL): this reads the string form with its quoting. A realm may have a ":", and a quoted
// "/" or null, which aren't allowed there.
func splitPrincipalName(s string, withRealm bool) (components []string, realm string, err error) {
	var (
		sb      strings.Builder
		inRealm bool
	)

	for i := 0; i < len(s); i++ {
		c := s[i]

		switch {
		case c == '\\':
			i++
			if i == len(s) {
				return nil, "", errors.New("principal name ends with an unpaired quoting character")
			}

			// RFC4120 §5.2.1 (SHOULD / NONE): control characters are not refused in names and realms. RFC 1964 even has
			// quoted forms for some, which give them here.
			sb.WriteByte(unquotePrincipalNameByte(s[i]))
		case c == '/' && inRealm:
			return nil, "", errors.New("principal name realm contains an unquoted /")
		case c == '/':
			components = append(components, sb.String())
			sb.Reset()
		case c == '@' && withRealm && inRealm:
			return nil, "", errors.New("principal name contains more than one unquoted @")
		case c == '@' && withRealm:
			components = append(components, sb.String())
			sb.Reset()

			inRealm = true
		// RFC4120 §5.2.2 (INFO / PARTIAL): a realm with a NUL is refused, but not when the NUL is written in its quoted
		// form, nor in a message that is received.
		case c == 0 && inRealm:
			return nil, "", errors.New("principal name realm contains a null")
		default:
			sb.WriteByte(c)
		}
	}

	if inRealm {
		return components, sb.String(), nil
	}

	return append(components, sb.String()), "", nil
}

func unquotePrincipalNameByte(c byte) byte {
	switch c {
	case 'n':
		return '\n'
	case 't':
		return '\t'
	case 'b':
		return '\b'
	case '0':
		return 0
	default:
		return c
	}
}

// ASVS v5.0.0-1.1.2 (L2 / FULL): the characters with a meaning in the string form of a name are quoted.
// ASVS v5.0.0-16.4.1 (L2 / PARTIAL): a newline is quoted, but RFC 1964 has no quoting for a carriage return or other
// control characters, and these names are logged.
//
// RFC1964 §2.1.3 (INFO / PARTIAL): the characters are quoted as in an exported name. The framing of an exported name
// object isn't implemented.
func quotePrincipalNameComponent(sb *strings.Builder, c string) {
	for i := 0; i < len(c); i++ {
		switch b := c[i]; b {
		case '/', '@', '\\':
			sb.WriteByte('\\')
			sb.WriteByte(b)
		case '\n':
			sb.WriteString(`\n`)
		case '\t':
			sb.WriteString(`\t`)
		case '\b':
			sb.WriteString(`\b`)
		case 0:
			sb.WriteString(`\0`)
		default:
			sb.WriteByte(b)
		}
	}
}
