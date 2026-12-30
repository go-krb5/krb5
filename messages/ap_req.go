// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package messages

import (
	"fmt"
	"slices"
	"time"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/asn1tools"
	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/iana"
	"github.com/go-krb5/krb5/iana/addrtype"
	"github.com/go-krb5/krb5/iana/asn1apptag"
	"github.com/go-krb5/krb5/iana/errorcode"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/iana/msgtype"
	"github.com/go-krb5/krb5/keytab"
	"github.com/go-krb5/krb5/krberror"
	"github.com/go-krb5/krb5/types"
)

type marshalAPReq struct {
	PVNO      int            `asn1:"explicit,tag:0"`
	MsgType   int            `asn1:"explicit,tag:1"`
	APOptions asn1.BitString `asn1:"explicit,tag:2"`
	// Ticket needs to be a raw value as it is wrapped in an APPLICATION tag.
	Ticket                 asn1.RawValue       `asn1:"explicit,tag:3"`
	EncryptedAuthenticator types.EncryptedData `asn1:"explicit,tag:4"`
}

// APReq implements RFC 4120 KRB_AP_REQ: https://tools.ietf.org/html/rfc4120#section-5.5.1.
type APReq struct {
	PVNO                   int                 `asn1:"explicit,tag:0"`
	MsgType                int                 `asn1:"explicit,tag:1"`
	APOptions              asn1.BitString      `asn1:"explicit,tag:2"`
	Ticket                 Ticket              `asn1:"explicit,tag:3"`
	EncryptedAuthenticator types.EncryptedData `asn1:"explicit,tag:4"`
	Authenticator          types.Authenticator `asn1:"optional"`
}

// NewAPReq generates a new KRB_AP_REQ struct.
//
// The authenticator is encrypted with the AP-REQ key usage of RFC 4120 Section 7.5.1. An AP_REQ carried as a
// TGS-REQ's PA-TGS-REQ takes a different usage and is built by newAPReqPATGSReq.
func NewAPReq(tkt Ticket, sessionKey types.EncryptionKey, auth types.Authenticator) (APReq, error) {
	return newAPReq(tkt, sessionKey, auth, keyusage.AP_REQ_AUTHENTICATOR)
}

// ASVS v5.0.0-9.2.2 (L2 / FULL): an authenticator for the KDC has another key usage than one for a service, so neither
// is accepted as the other.
func newAPReqPATGSReq(tkt Ticket, sessionKey types.EncryptionKey, auth types.Authenticator) (APReq, error) {
	return newAPReq(tkt, sessionKey, auth, keyusage.TGS_REQ_PA_TGS_REQ_AP_REQ_AUTHENTICATOR)
}

func newAPReq(tkt Ticket, sessionKey types.EncryptionKey, auth types.Authenticator, usage int) (APReq, error) {
	var a APReq

	ed, err := encryptAuthenticator(auth, sessionKey, usage)
	if err != nil {
		return a, krberror.Errorf(err, krberror.KRBMsgError, "error creating Authenticator for AP_REQ")
	}

	a = APReq{
		PVNO:                   iana.PVNO,
		MsgType:                msgtype.KRB_AP_REQ,
		APOptions:              types.NewKrbFlags(),
		Ticket:                 tkt,
		EncryptedAuthenticator: ed,
		Authenticator:          auth,
	}

	return a, nil
}

func encryptAuthenticator(a types.Authenticator, sessionKey types.EncryptionKey, usage int) (types.EncryptedData, error) {
	var ed types.EncryptedData

	m, err := a.Marshal()
	if err != nil {
		return ed, krberror.Errorf(err, krberror.EncodingError, "marshaling error of EncryptedData form of Authenticator")
	}

	// The authenticator is sealed under the session key, and RFC 4120 Section 5.2.9 has the kvno "only present in
	// messages encrypted under long lasting keys, such as principals' secret keys". The ticket's kvno names the
	// service's key, not this one, so none is written.
	//
	// ASVS v5.0.0-11.3.3 (L2 / FULL): the authenticator is encrypted and its integrity is protected.
	ed, err = crypto.GetEncryptedData(m, sessionKey, uint32(usage), 0) //nolint:gosec // G115: a key usage number.
	if err != nil {
		return ed, krberror.Errorf(err, krberror.EncryptingError, "error encrypting Authenticator")
	}

	return ed, nil
}

// DecryptAuthenticator decrypts the Authenticator within the AP_REQ.
// sessionKey may simply be the key within the decrypted EncPart of the ticket within the AP_REQ.
func (a *APReq) DecryptAuthenticator(sessionKey types.EncryptionKey) (err error) {
	// ASVS v5.0.0-9.1.1 (L1 / FULL): a valid authenticator shows that the client has the session key of the ticket.
	// ASVS v5.0.0-11.3.3 (L2 / FULL): the integrity of the authenticator is verified before it is decoded.
	ab, err := crypto.DecryptEncPart(a.EncryptedAuthenticator, sessionKey, keyusage.AP_REQ_AUTHENTICATOR)
	if err != nil {
		return fmt.Errorf("error decrypting authenticator: %w", err)
	}

	if err = a.Authenticator.Unmarshal(ab); err != nil {
		return fmt.Errorf("error unmarshalling authenticator: %w", err)
	}

	return nil
}

// Unmarshal bytes b into the APReq struct.
//
// ASVS v5.0.0-1.5.2 (L2 / FULL): the data is only decoded to this fixed type.
func (a *APReq) Unmarshal(b []byte) error {
	var m marshalAPReq

	// RFC4120 §1.5.1 (MUST / FULL): a message with an unknown extension is accepted, as with every message that is
	// decoded this way.
	// RFC4120 §1.5.1 (SHOULD / PARTIAL): an unknown extension is ignored, but its encoding is not kept.
	// RFC4120 §5.1.4 (SHOULD / FULL): a message with another application tag gives an error.
	// RFC4120 §5.1.5 (SHOULD / FULL): a tag above 30 is decoded, and gives an error like any other that does not match.
	_, err := asn1.UnmarshalWithParams(b, &m, fmt.Sprintf("application,explicit,tag:%v", asn1apptag.APREQ))
	if err != nil {
		return krberror.Errorf(err, krberror.EncodingError, "unmarshal error of AP_REQ")
	}

	// ASVS v5.0.0-9.2.2 (L2 / FULL): a message of another type is refused.
	// RFC4120 §3.2.3 (INFO / PARTIAL): another message type is refused with KRB_AP_ERR_MSG_TYPE. The version is not
	// checked, so KRB_AP_ERR_BADVERSION is never returned.
	if m.MsgType != msgtype.KRB_AP_REQ {
		return NewKRBError(types.PrincipalName{}, "", errorcode.KRB_AP_ERR_MSG_TYPE, errorcode.Lookup(errorcode.KRB_AP_ERR_MSG_TYPE))
	}

	// RFC4120 §5.2.4 (INFO / PARTIAL): the version of the message is not compared with 5, nor are those of the ticket
	// and the authenticator. No other message is checked for it either, only for its type.
	a.PVNO = m.PVNO
	a.MsgType = m.MsgType
	a.APOptions = m.APOptions
	a.EncryptedAuthenticator = m.EncryptedAuthenticator

	a.Ticket, err = unmarshalTicket(m.Ticket.Bytes)
	if err != nil {
		return krberror.Errorf(err, krberror.EncodingError, "unmarshalling error of Ticket within AP_REQ")
	}

	return nil
}

// Marshal APReq struct.
func (a *APReq) Marshal() ([]byte, error) {
	m := marshalAPReq{
		PVNO:                   a.PVNO,
		MsgType:                a.MsgType,
		APOptions:              a.APOptions,
		EncryptedAuthenticator: a.EncryptedAuthenticator,
	}

	var b []byte

	b, err := a.Ticket.Marshal()
	if err != nil {
		return b, err
	}

	m.Ticket = asn1.RawValue{
		Class:      asn1.ClassContextSpecific,
		IsCompound: true,
		Tag:        3,
		Bytes:      b,
	}

	mk, err := asn1tools.Marshal(m)
	if err != nil {
		return mk, krberror.Errorf(err, krberror.EncodingError, "marshaling error of AP_REQ")
	}

	mk = asn1tools.AddASNAppTag(mk, asn1apptag.APREQ)

	return mk, nil
}

// VerifyOption configures APReq.Verify.
type VerifyOption func(*verifyOptions)

type verifyOptions struct {
	ignoreTicketAddressesWithoutClientAddress bool
	ignoreNetBIOSTicketAddresses              bool
	permittedRealms                           []string
	acceptUncheckedTransitedRealms            bool
}

// IgnoreTicketAddressesWithoutClientAddress skips the check of the ticket's addresses when no client address is
// given to Verify. Without it a ticket that carries addresses is refused with KRB_AP_ERR_BADADDR when the client
// address is not known, as no address can match.
//
// This is an interoperability option, not part of the specification. RFC 4120 Section 3.2.3 has the addresses in the
// ticket "searched for an address matching the operating-system reported address of the client" and the
// KRB_AP_ERR_BADADDR error returned if "no match is found", https://www.rfc-editor.org/rfc/rfc4120#section-3.2.3
//
// MIT krb5 compares the addresses only when the application has given it the client's address, so an acceptor that
// does not know it, such as one behind a proxy or one fed tokens by another protocol, accepts such tickets.
//
// ASVS v5.0.0-8.2.4 (L3 / PARTIAL): a ticket that is limited to addresses is refused unless this is given. An
// application which gives it accepts such a ticket whenever it has no address of the client.
func IgnoreTicketAddressesWithoutClientAddress() VerifyOption {
	return func(o *verifyOptions) {
		o.ignoreTicketAddressesWithoutClientAddress = true
	}
}

// IgnoreNetBIOSTicketAddresses doesn't count the NetBIOS addresses of a ticket, so that one with no others is accepted
// from any address. The others are still checked. Without it such a ticket is refused with KRB_AP_ERR_BADADDR, as the
// address of a connection is never a NetBIOS one.
//
// This is an interoperability option, not part of the specification. RFC 4120 Section 3.2.3 has the addresses in the
// ticket "searched for an address matching the operating-system reported address of the client" and the
// KRB_AP_ERR_BADADDR error returned if "no match is found", https://www.rfc-editor.org/rfc/rfc4120#section-3.2.3
//
// Clients such as sspi-rs ask for tickets with the name of their computer as the only address, which the KDC of MIT krb5
// puts in them.
//
// ASVS v5.0.0-8.2.4 (L3 / PARTIAL): a ticket that only has NetBIOS addresses is refused unless this is given. An
// application which gives it accepts such a ticket from any address.
func IgnoreNetBIOSTicketAddresses() VerifyOption {
	return func(o *verifyOptions) {
		o.ignoreNetBIOSTicketAddresses = true
	}
}

// Verify an AP_REQ using service's keytab, spn and max acceptable clock skew duration.
// The service ticket encrypted part and authenticator will be decrypted as part of this operation.
//
// ASVS v5.0.0-7.2.1 (L1 / FULL): the service verifies the ticket itself, with its own key.
// ASVS v5.0.0-6.8.3 (L2 / SCOPE): a replayed AP_REQ isn't detected here. Use service.VerifyAPREQ, or remember the
// authenticators that were accepted.
func (a *APReq) Verify(kt *keytab.Keytab, d time.Duration, cAddr types.HostAddress, snameOverride *types.PrincipalName, opts ...VerifyOption) (bool, error) { //nolint:gocyclo // One check after the other, which are easier to audit together.
	var o verifyOptions

	for _, opt := range opts {
		opt(&o)
	}

	// Decrypt ticket's encrypted part with service key
	// TODO decrypt with service's session key from its TGT is use-to-user. Need to figure out how to get TGT.
	// if types.IsFlagSet(&a.APOptions, flags.APOptionUseSessionKey) {
	//	err := a.Ticket.Decrypt(tgt.DecryptedEncPart.Key)
	//	if err != nil {
	//		return false, krberror.Errorf(err, krberror.DecryptingError, "error decrypting encpart of ticket provided using session key")
	//	}
	// } else {
	//	err := a.Ticket.DecryptEncPart(*kt, &a.Ticket.SName)
	//	if err != nil {
	//		return false, krberror.Errorf(err, krberror.DecryptingError, "error decrypting encpart of service ticket provided")
	//	}
	// }.
	//
	// RFC4120 §3.7 (INFO / NONE): a service that is given a user-to-user ticket has to use the session key of its
	// ticket granting ticket. USE-SESSION-KEY is ignored, and only the keytab is used.
	// RFC4120 §5.5.1 (INFO / NONE): the option USE-SESSION-KEY is not looked at. A ticket that is encrypted with the
	// session key of a TGT is tried with the key of the keytab, which fails.
	// RFC4120 §8.1 (MUST / PARTIAL): user-to-user authentication is only supported for a client that asks for the
	// ticket. A service cannot accept one.
	// RFC6806 §6 (MUST / PARTIAL): the name in the ticket makes a difference unless the service sets the principal of
	// its keytab. A ticket for an alias that the keytab does not have is refused then.
	sname := &a.Ticket.SName
	if snameOverride != nil {
		sname = snameOverride
	}

	// ASVS v5.0.0-6.8.2 (L2 / FULL): a ticket is refused unless its encrypted part decrypts and verifies with the key
	// of the service.
	// RFC4120 §3.2.3 (INFO / PARTIAL): a ticket that does not decrypt is refused, but the error is not a
	// KRB_AP_ERR_BAD_INTEGRITY.
	// MS-KILE §3.4.5 (INFO / NONE): a ticket that has been modified is refused, but the error is not a
	// KRB_AP_ERR_MODIFIED.
	// MS-KILE §3.4.5 (MUST / PARTIAL): a ticket encrypted with DES is refused, as DES is not implemented, but the error
	// is not a KRB_AP_ERR_MODIFIED.
	err := a.Ticket.DecryptEncPart(kt, sname)
	if err != nil {
		return false, krberror.Errorf(err, krberror.DecryptingError, "error decrypting encpart of service ticket provided")
	}

	// Check time validity of ticket.
	ok, err := a.Ticket.Valid(d)
	if err != nil || !ok {
		return ok, err
	}

	// Check client's address is listed in the client addresses in the ticket. Skipping the check when the client's
	// address is not known is interoperability with MIT krb5 when allowed, not RFC 4120 Section 3.2.3:
	// https://www.rfc-editor.org/rfc/rfc4120#section-3.2.3
	//
	// Ignoring NetBIOS addresses is interoperability with sspi-rs when allowed, not that section either.
	ignore := o.ignoreTicketAddressesWithoutClientAddress && len(cAddr.Address) == 0 ||
		o.ignoreNetBIOSTicketAddresses && !slices.ContainsFunc(a.Ticket.DecryptedEncPart.CAddr, func(h types.HostAddress) bool { return h.AddrType != addrtype.NetBios })
	if len(a.Ticket.DecryptedEncPart.CAddr) > 0 && !ignore {
		// If client addresses are present check if any of them match the source IP that sent the APReq
		// If there is no match return KRB_AP_ERR_BADADDR error.
		//
		// ASVS v5.0.0-8.2.4 (L3 / FULL): a ticket that is limited to addresses is refused from others. Those without
		// addresses are accepted from anywhere.
		// RFC4120 §3.2.3 (INFO / FULL): the address of the client has to be in the ticket if it has any.
		// IgnoreTicketAddressesWithoutClientAddress and IgnoreNetBIOSTicketAddresses turn this off for some tickets.
		if !types.HostAddressesContains(a.Ticket.DecryptedEncPart.CAddr, cAddr) {
			return false, NewKRBError(a.Ticket.SName, a.Ticket.Realm, errorcode.KRB_AP_ERR_BADADDR, "client address not within the list contained in the service ticket")
		}
	}

	// ASVS v5.0.0-6.8.1 (L2 / FULL): a realm on the way cannot vouch for a user of another realm unless it is trusted
	// to.
	if err = a.Ticket.verifyTransited(&o); err != nil {
		return false, err
	}

	// Decrypt authenticator with session key from ticket's encrypted part.
	//
	// ASVS v5.0.0-6.8.2 (L2 / FULL): a ticket is refused unless the client proves that it has the session key.
	err = a.DecryptAuthenticator(a.Ticket.DecryptedEncPart.Key)
	if err != nil {
		// RFC4120 §3.2.3 (INFO / FULL): an authenticator that does not decrypt gives KRB_AP_ERR_BAD_INTEGRITY.
		// MS-KILE §3.4.5 (INFO / NONE): an authenticator that has been modified gives the error of RFC 4120 and not
		// KRB_AP_ERR_MODIFIED.
		return false, NewKRBError(a.Ticket.SName, a.Ticket.Realm, errorcode.KRB_AP_ERR_BAD_INTEGRITY, "could not decrypt authenticator")
	}

	// Check the client name and realm in the authenticator are the same as those in the ticket. RFC 4120 section 3.2.3
	// requires both to be compared. The authenticator is generated by the client and sealed only under the session key
	// the client holds, so its client identity is not trustworthy on its own; only the ticket's encrypted part is
	// sealed by the KDC. Omitting the realm comparison would let a client present a ticket for its own principal while
	// naming any realm it chooses in the authenticator.
	//
	// ASVS v5.0.0-2.2.3 (L2 / FULL): the name in the authenticator has to be the one that the KDC authenticated.
	// RFC4120 §3.2.3 (INFO / FULL): the name and realm of the authenticator are compared to those of the ticket.
	if !a.Authenticator.CName.Equal(a.Ticket.DecryptedEncPart.CName) {
		return false, NewKRBError(a.Ticket.SName, a.Ticket.Realm, errorcode.KRB_AP_ERR_BADMATCH, "CName in Authenticator does not match that in service ticket")
	}

	// ASVS v5.0.0-2.2.3 (L2 / FULL): the realm in the authenticator has to be the one that the KDC authenticated.
	// ASVS v5.0.0-6.8.1 (L2 / FULL): a client cannot name another realm than its own.
	// RFC4120 §6.1 (INFO / FULL): realm names are compared with their case.
	if a.Authenticator.CRealm != a.Ticket.DecryptedEncPart.CRealm {
		return false, NewKRBError(a.Ticket.SName, a.Ticket.Realm, errorcode.KRB_AP_ERR_BADMATCH, "CRealm in Authenticator does not match that in service ticket")
	}

	// Check the clock skew between the client and the service server.
	ct := a.Authenticator.CTime.Add(time.Duration(a.Authenticator.Cusec) * time.Microsecond)

	t := time.Now().UTC()
	// ASVS v5.0.0-9.2.1 (L1 / FULL): the time of the authenticator has to be within the clock skew.
	// RFC4120 §3.2.3 (INFO / FULL): the time of the client may differ from the local one by the allowed clock skew.
	// MS-KILE §2.2.2 (SHOULD / NONE): the error for a clock skew does not have a KERB-ERROR-DATA.
	// MS-KILE §3.4.5 (INFO / PARTIAL): the error is a KRB_AP_ERR_SKEW, but has no KERB-ERROR-DATA for the recovery of
	// the clock skew.
	if t.Sub(ct) > d || ct.Sub(t) > d {
		return false, NewKRBError(a.Ticket.SName, a.Ticket.Realm, errorcode.KRB_AP_ERR_SKEW, fmt.Sprintf("clock skew with client too large. greater than %v seconds", d))
	}

	// ASVS v5.0.0-2.2.1 (L1 / PARTIAL): authorization data of an unknown type is not refused, although it can restrict
	// what the ticket is for.
	// RFC4120 §5.2.6 (MUST / NONE): authentication has to fail for an authorization data element that is not known and
	// not in one such as AD-IF-RELEVANT. The elements of the ticket and the authenticator are not looked at, so it
	// succeeds.
	// RFC4120 §5.2.6.3 (MUST / NONE): a ticket with an AD-AND-OR element has to be refused, as the element is not
	// implemented. It is accepted.
	// RFC6111 §3.1 (MUST / NONE): a client with a well-known name has to be refused, as none is supported. It is
	// accepted like any other, also WELLKNOWN/ANONYMOUS.
	// RFC6111 §3.2 (MUST / NONE): a client of a well-known realm has to be refused, as none is supported. It is
	// accepted like any other, also one of WELLKNOWN:ANONYMOUS.
	// RFC6111 §4 (MUST / NONE): authentication does not fail for a well-known name that is not supported.
	// RFC6806 §6 (SHOULD / NONE): the aliases of the client in AD-LOGIN-ALIAS are not read.
	return true, nil
}
