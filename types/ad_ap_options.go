// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package types

import (
	"encoding/binary"
	"fmt"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/asn1tools"
	"github.com/go-krb5/krb5/iana/adtype"
)

// ADAPOptions is the value of the AD-AUTH-DATA-AP-OPTIONS authorization data described by MS-KILE Section 2.2.5.
//
// The zero value means the peer sent no such element, which for ADAPOptionsCBT is the state a Kerberos
// implementation predating KILE's channel binding support is in. It is not a claim that the peer rejects channel
// bindings.
type ADAPOptions uint32

// UnmarshalADAPOptions reads the four octet little-endian value.
func UnmarshalADAPOptions(b []byte) (ADAPOptions, error) {
	// ASVS v5.0.0-1.4.1 (L2 / FULL): the length is checked before the value is read.
	// ASVS v5.0.0-2.2.1 (L1 / FULL): only a value of exactly four octets is accepted.
	if len(b) != adAPOptionsLen {
		return 0, fmt.Errorf("AD-AUTH-DATA-AP-OPTIONS is %d octets rather than %d", len(b), adAPOptionsLen)
	}

	return ADAPOptions(binary.LittleEndian.Uint32(b)), nil
}

// Marshal returns the four octet little-endian encoding.
func (o ADAPOptions) Marshal() []byte {
	b := make([]byte, adAPOptionsLen)
	binary.LittleEndian.PutUint32(b, uint32(o))

	return b
}

// Has reports whether the option given is set.
func (o ADAPOptions) Has(opt uint32) bool {
	return uint32(o)&opt != 0
}

// AuthorizationData wraps the options in the AD-IF-RELEVANT element MS-KILE Section 3.2.5.2 requires: "the client
// sends the Authorization Data Type AD-AUTH-DATA-AP-OPTIONS (143) data in the first AD-IF-RELEVANT element".
//
// AD-IF-RELEVANT is the right container because RFC 4120 Section 5.2.6.1 lets a receiver that does not understand
// the enclosed elements ignore them, which is what any non-KILE acceptor will do with these.
func (o ADAPOptions) AuthorizationData() (AuthorizationData, error) {
	inner := AuthorizationData{
		{ADType: adtype.ADAuthDataAPOptions, ADData: o.Marshal()},
	}

	b, err := asn1tools.Marshal(inner)
	if err != nil {
		return nil, fmt.Errorf("error marshalling AD-AUTH-DATA-AP-OPTIONS: %w", err)
	}

	// RFC4120 §1.5.1 (SHOULD / FULL): an optional element is enclosed in AD-IF-RELEVANT.
	return AuthorizationData{{ADType: adtype.ADIfRelevant, ADData: b}}, nil
}

// ADAPOptionsFromAuthorizationData returns the KILE AP options an authenticator carries, or zero when it carries
// none.
//
// Both the AD-IF-RELEVANT nesting MS-KILE specifies and a bare top level entry are accepted, because the value is
// read to learn what a peer supports rather than to make an authorization decision, and a peer that placed it one
// level out has still told us the same thing. A malformed entry is treated as absent for the same reason.
//
// ASVS v5.0.0-15.2.2 (L2 / PARTIAL): the depth of the nesting isn't limited, and each level decodes a copy of all that
// is within it, so the time grows with the square of the size. An authenticated client can send about 1 MB in an HTTP
// header. A lower MaxHeaderBytes of the http.Server limits it.
func ADAPOptionsFromAuthorizationData(ad AuthorizationData) ADAPOptions {
	for _, e := range ad {
		// MS-KILE §3.2.5.8 (MUST / FULL): other elements, such as the type 145 for one machine only, are ignored.
		switch e.ADType {
		case adtype.ADAuthDataAPOptions:
			if o, err := UnmarshalADAPOptions(e.ADData); err == nil {
				return o
			}
		case adtype.ADIfRelevant:
			var inner AuthorizationData

			if _, err := asn1.Unmarshal(e.ADData, &inner); err != nil {
				continue
			}

			if o := ADAPOptionsFromAuthorizationData(inner); o != 0 {
				return o
			}
		}
	}

	return 0
}
