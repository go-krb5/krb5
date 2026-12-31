// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package messages

import (
	"errors"
	"fmt"

	"github.com/go-krb5/krb5/iana/adtype"
	"github.com/go-krb5/krb5/iana/errorcode"
	"github.com/go-krb5/krb5/types"
)

// AcceptUnknownAuthorizationData accepts a ticket or authenticator with authorization data that this library doesn't
// know, even though it isn't marked as optional. Without it such an AP-REQ is refused with KRB_ERR_GENERIC.
//
// This is an interoperability option, not part of the specification. RFC 4120 Section 5.2.6 says that if an unknown type
// is received "then, unless it is encapsulated in a known authorization data element amending the criticality of the
// elements it contains, authentication MUST fail", https://www.rfc-editor.org/rfc/rfc4120#section-5.2.6
//
// Windows ignores such data, as MS-KILE Section 3.1.5.5 describes. It can restrict what a ticket may be used for, so an
// application that gives this option should check the AuthorizationData of the ticket and the authenticator itself.
//
// ASVS v5.0.0-2.2.1 (L1 / PARTIAL): unknown authorization data is refused unless this is given. An application which
// gives it accepts tickets without knowing what they are restricted to.
func AcceptUnknownAuthorizationData() VerifyOption {
	return func(o *verifyOptions) {
		o.acceptUnknownAuthorizationData = true
	}
}

// VerifyAuthorizationData checks that a decrypted ticket has no authorization data that this library doesn't know,
// unless it is marked as optional. APReq.Verify does this too, so it is only for a service that gets a ticket in another
// way. Of the options, AcceptUnknownAuthorizationData applies.
//
// RFC 4120 Section 5.2.6: https://www.rfc-editor.org/rfc/rfc4120#section-5.2.6
func (t *Ticket) VerifyAuthorizationData(opts ...VerifyOption) error {
	if len(t.DecryptedEncPart.Key.KeyValue) == 0 {
		return errors.New("the ticket has not been decrypted, so its authorization data is not known")
	}

	var o verifyOptions

	for _, opt := range opts {
		opt(&o)
	}

	return t.verifyAuthorizationData(&o, t.DecryptedEncPart.AuthorizationData)
}

// ASVS v5.0.0-2.2.1 (L1 / FULL): authorization data of an unknown type is refused, as it can restrict what the ticket is
// for.
// RFC4120 §1.5.1 (MUST / FULL): a ticket or authenticator with authorization data of an unknown type is refused, unless
// AcceptUnknownAuthorizationData is used.
// RFC4120 §5.2.6 (MUST / FULL): authentication fails for an element that is not known and not in one such as
// AD-IF-RELEVANT, unless AcceptUnknownAuthorizationData is used.
// MS-KILE §3.1.5.5 (INFO / PARTIAL): unknown authorization data is only ignored with AcceptUnknownAuthorizationData, or
// if it is in AD-IF-RELEVANT. RFC 4120 requires the refusal.
func (t *Ticket) verifyAuthorizationData(o *verifyOptions, ad types.AuthorizationData) error {
	if o.acceptUnknownAuthorizationData {
		return nil
	}

	for _, e := range ad {
		switch e.ADType {
		// RFC4120 §5.2.6.1 (MAY / FULL): what is in AD-IF-RELEVANT is not checked, as unknown elements in it are ignored.
		// RFC4120 §5.2.6.2 (MAY / FULL): AD-KDC-ISSUED is ignored.
		// RFC6113 §5.5 (MUST / FULL): AD-authentication-strength is ignored, so its hint and value fields are too.
		// RFC7751 §5 (MAY / FULL): AD-CAMMAC is ignored, within AD-IF-RELEVANT or not.
		// RFC8129 §3 (MAY / FULL): AD-AUTHENTICATION-INDICATOR is ignored, within AD-CAMMAC or not.
		case adtype.ADIfRelevant, adtype.ADKDCIssued, adtype.ADAuthenticationStrength, adtype.ADCAMMAC, adtype.ADAuthenticationIndicator:
		// The elements in AD-MANDATORY-FOR-KDC are for the KDC, and types.ADAPOptionsFromAuthorizationData reads the other.
		case adtype.ADMandatoryForKDC, adtype.ADAuthDataAPOptions:
		default:
			// RFC4120 §5.2.6.3 (MUST / FULL): a ticket with AD-AND-OR is refused, as the element is not implemented.
			// RFC4556 §3.2.3 (SHOULD / PARTIAL): AD-INITIAL-VERIFIED-CAS outside of AD-IF-RELEVANT, which the KDC did not
			// find acceptable, is refused. There is no policy that could accept it.
			return NewKRBError(t.SName, t.Realm, errorcode.KRB_ERR_GENERIC,
				fmt.Sprintf("authorization data of type %d is not supported and not marked as optional", e.ADType))
		}
	}

	return nil
}
