// SPDX-FileCopyrightText: 2019 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package spnego

import (
	"context"
	"errors"
	"fmt"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/asn1tools"
	"github.com/go-krb5/krb5/client"
	"github.com/go-krb5/krb5/gssapi"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/service"
	"github.com/go-krb5/krb5/types"
)

// https://msdn.microsoft.com/en-us/library/ms995330.aspx

// NegState is a type to indicate the SPNEGO negotiation state.
type NegState int

// Negotiation state values.
//
// RFC4178 §A (INFO / FULL): the values are those of negState in the ASN.1 module.
const (
	NegStateAcceptCompleted  NegState = 0
	NegStateAcceptIncomplete NegState = 1
	NegStateReject           NegState = 2
	NegStateRequestMIC       NegState = 3
)

// NegTokenInit implements Negotiation Token of type Init.
type NegTokenInit struct {
	MechTypes       []asn1.ObjectIdentifier
	ReqFlags        asn1.BitString
	MechTokenBytes  []byte
	MechListMIC     []byte
	mechToken       gssapi.ContextToken
	settings        *service.Settings
	mechTypesRaw    []byte
	respMechListMIC []byte
}

// MS-SPNG §2.2.1 (SHOULD / NONE): there is no negHints. The library never sends NegTokenInit2. If one is received, its
// negHints and its mechListMIC, which has another tag here, are ignored.
type marshalNegTokenInit struct {
	// RFC4178 §4.1 (INFO / FULL): a mechanism is an object identifier, and the list is a sequence of them.
	MechTypes []asn1.ObjectIdentifier `asn1:"explicit,tag:0"`

	// RFC4178 §4.2.1 (RECOMMENDED / FULL): the library never sets the flags, so they are left out.
	// RFC4178 §4.2.1 (SHOULD / FULL): the library never sets the flags, so they are left out.
	// RFC4178 §A (RECOMMENDED / FULL): the library never sets the flags, so they are left out.
	// MS-SPNG §2.2.1 (SHOULD / FULL): the library never sets the flags, so they are left out.
	// MS-SPNG §3.1.1 (SHOULD / FULL): the library never sets the flags, so they are left out.
	ReqFlags asn1.BitString `asn1:"explicit,optional,tag:1"`

	MechTokenBytes []byte `asn1:"explicit,optional,omitempty,tag:2"`

	MechListMIC []byte `asn1:"explicit,optional,omitempty,tag:3"`
}

// NegTokenResp implements Negotiation Token of type Resp/Targ.
type NegTokenResp struct {
	NegState        asn1.Enumerated
	SupportedMech   asn1.ObjectIdentifier
	ResponseToken   []byte
	MechListMIC     []byte
	mechToken       gssapi.ContextToken
	settings        *service.Settings
	mechTypes       []asn1.ObjectIdentifier
	mechTypesRaw    []byte
	respMechListMIC []byte
}

type marshalNegTokenResp struct {
	// RFC4178 §4.2.2 (MUST / FULL): the state is in every token that is sent, so also in the first reply.
	// RFC4178 §A (MUST / FULL): the state is in every token that is sent, so also in the first reply.
	// RFC4178 §4.2.2 (MAY / NONE): the state may be left out after the first reply. A token without it is refused,
	// instead of taking the state from the Kerberos context.
	NegState asn1.Enumerated `asn1:"explicit,tag:0"`

	SupportedMech asn1.ObjectIdentifier `asn1:"explicit,optional,tag:1"`

	ResponseToken []byte `asn1:"explicit,optional,omitempty,tag:2"`

	// MechListMIC protects the initiator's MechTypes; see RFC 4178 Section 5 and mechlist_mic.go.
	MechListMIC []byte `asn1:"explicit,optional,omitempty,tag:3"`
}

// NegTokenTarg implements Negotiation Token of type Resp/Targ.
type NegTokenTarg NegTokenResp

// Marshal an Init negotiation token.
func (n *NegTokenInit) Marshal() ([]byte, error) {
	m := marshalNegTokenInit{
		MechTypes:      n.MechTypes,
		ReqFlags:       n.ReqFlags,
		MechTokenBytes: n.MechTokenBytes,
		MechListMIC:    n.MechListMIC,
	}

	b, err := asn1tools.Marshal(m)
	if err != nil {
		return nil, err
	}

	nt := asn1.RawValue{
		Tag:        0,
		Class:      2,
		IsCompound: true,
		Bytes:      b,
	}

	nb, err := asn1tools.Marshal(nt)
	if err != nil {
		return nil, err
	}

	return nb, nil
}

// Unmarshal an Init negotiation token.
func (n *NegTokenInit) Unmarshal(b []byte) error {
	init, nt, err := UnmarshalNegToken(b)
	if err != nil {
		return err
	}

	if !init {
		return errors.New("bytes were not that of a NegTokenInit")
	}

	nInit := nt.(NegTokenInit)

	n.MechTokenBytes = nInit.MechTokenBytes
	n.MechListMIC = nInit.MechListMIC
	n.MechTypes = nInit.MechTypes
	n.ReqFlags = nInit.ReqFlags
	n.mechTypesRaw = nInit.mechTypesRaw

	return nil
}

// Verify an Init negotiation token.
//
// Kerberos is selected wherever it appears in mechTypes rather than only at the head of the list. RFC 4178 Section
// 4.2.2 has the acceptor name the mechanism it selected and ask for another leg, which is what an initiator offering
// NegoEx or NTLM ahead of Kerberos, the ordinary Windows case, expects to happen.
//
// ASVS v5.0.0-2.2.1 (L1 / FULL): Kerberos has to be in the list of mechanisms.
func (n *NegTokenInit) Verify() (bool, gssapi.Status) {
	// RFC4178 §3.1 (MUST / FULL): the first mechanism of the list that the acceptor has is chosen, and it only has
	// Kerberos.
	i := kerberosMechIndex(n.MechTypes)
	// RFC4178 §3.2 (MUST / FULL): without Kerberos in the list the negotiation ends with the status for a bad
	// mechanism.
	if i < 0 {
		return false, gssapi.Status{Code: gssapi.StatusBadMech, Message: noSupportedMechMsg}
	}

	// The optimistic mechToken belongs to the first mechanism in the list. When that is not Kerberos the token is
	// not ours to read, so the reply names Kerberos and the initiator sends a Kerberos token of its own in the
	// leg that follows.
	if i > 0 || (n.mechToken == nil && n.MechTokenBytes == nil) {
		return false, gssapi.Status{Code: gssapi.StatusContinueNeeded}
	}

	mt := new(KRB5Token)

	if n.mechToken == nil {
		// RFC4178 §3.2 (MUST / FULL): the optimistic token is given to Kerberos if that is the first mechanism of the
		// list.
		if err := mt.unmarshalInitial(n.MechTokenBytes, n.settings); err != nil {
			return false, gssapi.Status{Code: gssapi.StatusDefectiveToken, Message: err.Error()}
		}

		n.mechToken = mt
	} else {
		var ok bool

		mt, ok = n.mechToken.(*KRB5Token)
		if !ok {
			return false, gssapi.Status{Code: gssapi.StatusDefectiveToken, Message: unexpectedMechMsg}
		}
	}

	// A mech token the negotiation token already held, such as one built by NewNegTokenInitKRB5 rather than read
	// from bytes, is verified with the acceptor's settings too.
	mt.settings = n.settings

	ok, status := mt.Verify()
	if !ok || status.Code != gssapi.StatusComplete {
		return ok, status
	}

	if err := n.exchangeMechListMIC(mt); err != nil {
		return false, gssapi.Status{Code: gssapi.StatusDefectiveToken, Message: err.Error()}
	}

	return ok, status
}

func (n *NegTokenInit) exchangeMechListMIC(mt *KRB5Token) error {
	var err error

	n.respMechListMIC, err = exchangeMechListMIC(n.MechListMIC, n.mechTypesRaw, n.MechTypes, mt)

	return err
}

func exchangeMechListMIC(mic, raw []byte, mechTypes []asn1.ObjectIdentifier, mt *KRB5Token) ([]byte, error) {
	// ASVS v5.0.0-9.1.1 (L1 / PARTIAL): a client that sends no checksum for the list of mechanisms is accepted. A
	// changed list can't lead to a weaker one, as Kerberos is the only one.
	// RFC4178 §5 (MUST / NONE): a token without a checksum is accepted even if Kerberos is not the first mechanism of
	// the initiator, where checksums have to be exchanged.
	// RFC4178 §5 (MAY / FULL): if Kerberos is the first mechanism no checksum is needed, as the acceptor has no other
	// that it prefers, and none is sent if the initiator sent none.
	// RFC4178 §7 (INFO / PARTIAL): a changed list is not detected without a checksum. The change cannot select a weaker
	// mechanism, as Kerberos is the only one.
	if len(mic) == 0 {
		return nil, nil
	}

	key, err := mt.contextKey()
	if err != nil {
		return nil, err
	}

	payload, err := mechListMICPayload(raw, mechTypes)
	if err != nil {
		return nil, err
	}

	// RFC4178 §5 (MUST / FULL): a checksum of the initiator is verified, and an incorrect one ends the negotiation with
	// the status for a defective token.
	if _, err = verifyMechListMIC(mic, payload, key, false, false); err != nil {
		return nil, err
	}

	subkey, err := mt.assertedSubkey()
	if err != nil {
		return nil, err
	}

	seq, err := mt.acceptorSequenceNumber()
	if err != nil {
		return nil, err
	}

	// The acceptor's MIC is its first per-message token, so it carries the acceptor's initial sequence number,
	// https://www.rfc-editor.org/rfc/rfc4121#section-4.2.1
	//
	// Once the acceptor asserts a subkey it is the base key of the acceptor's tokens, which are flagged
	// AcceptorSubkey, https://www.rfc-editor.org/rfc/rfc4121#section-2 and
	// https://www.rfc-editor.org/rfc/rfc4121#section-4.2.2
	//
	// RFC4178 §5 (INFO / FULL): a correct checksum of the initiator is answered with one of the acceptor.
	if len(subkey.KeyValue) > 0 {
		return newSequencedMechListMIC(payload, subkey, true, true, seqNum(seq))
	}

	return newSequencedMechListMIC(payload, key, true, false, seqNum(seq))
}

// Context returns the SPNEGO context which will contain any verify user identity information.
func (n *NegTokenInit) Context() context.Context {
	if n.mechToken != nil {
		mt, ok := n.mechToken.(*KRB5Token)
		if !ok {
			return nil
		}

		return mt.Context()
	}

	return nil
}

// Marshal a Resp/Targ negotiation token.
func (n *NegTokenResp) Marshal() ([]byte, error) {
	m := marshalNegTokenResp{
		NegState:      n.NegState,
		SupportedMech: n.SupportedMech,
		ResponseToken: n.ResponseToken,
		MechListMIC:   n.MechListMIC,
	}

	b, err := asn1tools.Marshal(m)
	if err != nil {
		return nil, err
	}

	nt := asn1.RawValue{
		Tag:        1,
		Class:      2,
		IsCompound: true,
		Bytes:      b,
	}

	nb, err := asn1tools.Marshal(nt)
	if err != nil {
		return nil, err
	}

	return nb, nil
}

// Unmarshal a Resp/Targ negotiation token.
func (n *NegTokenResp) Unmarshal(b []byte) error {
	init, nt, err := UnmarshalNegToken(b)
	if err != nil {
		return err
	}

	if init {
		return errors.New("bytes were not that of a NegTokenResp")
	}

	nResp := nt.(NegTokenResp)
	n.MechListMIC = nResp.MechListMIC
	n.NegState = nResp.NegState
	n.ResponseToken = nResp.ResponseToken
	n.SupportedMech = nResp.SupportedMech

	return nil
}

// Verify a Resp/Targ negotiation token.
//
// RFC 4178 Section 4.2.2 puts supportedMech "only in the first reply from the target", so a token continuing an
// exchange carries none and the mechanism is the one already agreed. Its absence is therefore accepted; a
// mechanism that is named and is not Kerberos is not.
//
// ASVS v5.0.0-2.2.1 (L1 / FULL): a token that names another mechanism than Kerberos is refused.
func (n *NegTokenResp) Verify() (bool, gssapi.Status) {
	if len(n.SupportedMech) > 0 && !isKerberosMech(n.SupportedMech) {
		return false, gssapi.Status{Code: gssapi.StatusBadMech, Message: noSupportedMechMsg}
	}

	// RFC4178 §4.2.2 (INFO / NONE): the state that the initiator sends is not read, so a token with the state reject is
	// verified like any other.
	if n.mechToken == nil && n.ResponseToken == nil {
		return false, gssapi.Status{Code: gssapi.StatusContinueNeeded}
	}

	mt := new(KRB5Token)

	if n.mechToken == nil {
		if err := mt.Unmarshal(n.ResponseToken); err != nil {
			return false, gssapi.Status{Code: gssapi.StatusDefectiveToken, Message: err.Error()}
		}

		n.mechToken = mt
	} else {
		var ok bool

		mt, ok = n.mechToken.(*KRB5Token)
		if !ok {
			return false, gssapi.Status{Code: gssapi.StatusDefectiveToken, Message: unexpectedMechMsg}
		}
	}

	// A mech token the negotiation token already held, such as one built by NewNegTokenInitKRB5 rather than read
	// from bytes, is verified with the acceptor's settings too.
	mt.settings = n.settings

	ok, status := mt.Verify()
	if !ok || status.Code != gssapi.StatusComplete {
		return ok, status
	}

	if err := n.exchangeMechListMIC(mt); err != nil {
		return false, gssapi.Status{Code: gssapi.StatusDefectiveToken, Message: err.Error()}
	}

	return ok, status
}

func (n *NegTokenResp) exchangeMechListMIC(mt *KRB5Token) error {
	// RFC4178 §5 (MUST / PARTIAL): a checksum in a later token is only verified if one SPNEGO value handles the whole
	// exchange. SPNEGOKRB5Authenticate has a new one for each request, so it refuses a token with the checksum that is
	// required if Kerberos is not the first mechanism.
	if len(n.MechListMIC) > 0 && len(n.mechTypesRaw) == 0 && len(n.mechTypes) == 0 {
		// ASVS v5.0.0-16.5.3 (L2 / FULL): a checksum that can't be verified is an error.
		return errors.New("the negotiation carries a mechListMIC but this acceptor did not retain the mechanism list it protects, so it cannot be verified: drive the whole exchange through one SPNEGO value")
	}

	var err error

	n.respMechListMIC, err = exchangeMechListMIC(n.MechListMIC, n.mechTypesRaw, n.mechTypes, mt)

	return err
}

// State returns the negotiation state of the negotiation response.
func (n *NegTokenResp) State() NegState {
	return NegState(n.NegState)
}

// Context returns the SPNEGO context which will contain any verify user identity information.
func (n *NegTokenResp) Context() context.Context {
	if n.mechToken != nil {
		mt, ok := n.mechToken.(*KRB5Token)
		if !ok {
			return nil
		}

		return mt.Context()
	}

	return nil
}

// UnmarshalNegToken umarshals and returns either a NegTokenInit or a NegTokenResp.
//
// The boolean indicates if the response is a NegTokenInit.
// If error is nil and the boolean is false the response is a NegTokenResp.
//
// ASVS v5.0.0-1.5.2 (L2 / FULL): untrusted data is only decoded to these two types.
func UnmarshalNegToken(b []byte) (bool, any, error) {
	var a asn1.RawValue

	// RFC4178 §4.2 (INFO / PARTIAL): the choice is made by the number of the tag. It is not checked that its class is
	// context-specific, that a NegTokenResp has no framing and that nothing follows the token.
	_, err := asn1.Unmarshal(b, &a, asn1.WithUnmarshalAllowTypeGeneralString(true))
	if err != nil {
		return false, nil, fmt.Errorf("error unmarshalling NegotiationToken: %w", err)
	}

	switch a.Tag {
	case 0:
		// RFC4178 §6 (MUST / FULL): fields after the known ones are ignored.
		// MS-SPNG §3.2.5 (SHOULD / FULL): the negHints of a NegTokenInit2 are ignored.
		var n marshalNegTokenInit

		_, err = asn1.Unmarshal(a.Bytes, &n, asn1.WithUnmarshalAllowTypeGeneralString(true))
		if err != nil {
			return false, nil, fmt.Errorf("error unmarshalling NegotiationToken type %d (Init): %w", a.Tag, err)
		}

		// MechTypeList is a SEQUENCE OF, so a token carrying a zero length one decodes without error. RFC 4178
		// Section 4.2.1 defines the field as "one or more security mechanisms available for the initiator", so a
		// token offering none is malformed: there is no mechanism to negotiate.
		//
		// ASVS v5.0.0-2.2.1 (L1 / FULL): a token without a mechanism is refused.
		// RFC4178 §4.2.1 (INFO / FULL): a token without a mechanism is refused.
		if len(n.MechTypes) == 0 {
			return false, nil, errors.New("NegTokenInit does not contain any mechanism types")
		}

		nt := NegTokenInit{
			MechTypes:      n.MechTypes,
			ReqFlags:       n.ReqFlags,
			MechTokenBytes: n.MechTokenBytes,
			MechListMIC:    n.MechListMIC,
			mechTypesRaw:   mechTypeListBytes(a.Bytes),
		}

		return true, nt, nil
	case 1:
		// RFC4178 §6 (MUST / FULL): fields after the known ones are ignored.
		var n marshalNegTokenResp

		_, err = asn1.Unmarshal(a.Bytes, &n, asn1.WithUnmarshalAllowTypeGeneralString(true))
		if err != nil {
			return false, nil, fmt.Errorf("error unmarshalling NegotiationToken type %d (Resp/Targ): %w", a.Tag, err)
		}

		nt := NegTokenResp{
			NegState:      n.NegState,
			SupportedMech: n.SupportedMech,
			ResponseToken: n.ResponseToken,
			MechListMIC:   n.MechListMIC,
		}

		return false, nt, nil
	default:
		return false, nil, errors.New("unknown choice type for NegotiationToken")
	}
}

func mechTypeListBytes(b []byte) []byte {
	var raw struct {
		MechTypes asn1.RawValue `asn1:"explicit,tag:0"`
	}

	if _, err := asn1.Unmarshal(b, &raw, asn1.WithUnmarshalAllowTypeGeneralString(true)); err != nil {
		return nil
	}

	return raw.MechTypes.Bytes
}

// NewNegTokenInitKRB5 creates new Init negotiation token for Kerberos 5.
func NewNegTokenInitKRB5(cl *client.Client, tkt messages.Ticket, sessionKey types.EncryptionKey, opts ...KRB5TokenOption) (NegTokenInit, error) {
	// The Delegation option is not folded into these flags here: NewKRB5TokenAPREQ does that for every caller, so
	// that the option means the same thing whichever entry point receives it.
	//
	// RFC4178 §3 (INFO / FULL): integrity protection is always requested.
	//
	// RFC4752 §3.1 (MUST / FULL): the flags for integrity and confidentiality are always set.
	// RFC2744 §4.5 (INFO / PARTIAL): the flag for confidentiality is always set. The application isn't told whether it
	// is available.
	flagsGSSAPI := []int{gssapi.ContextFlagInteg, gssapi.ContextFlagConf}

	mt, err := NewKRB5TokenAPREQ(cl, tkt, sessionKey, flagsGSSAPI, []int{}, opts...)
	if err != nil {
		return NegTokenInit{}, fmt.Errorf("error getting KRB5 token; %w", err)
	}

	mtb, err := mt.Marshal()
	if err != nil {
		// RFC4120 §3.2.1 (SHOULD / FULL): the AP_REQ is part of the first message of the negotiation.
		return NegTokenInit{}, fmt.Errorf("error marshalling KRB5 token; %w", err)
	}

	// The token is kept as well as its bytes: an initiator that asked for mutual authentication has
	// to remember the ctime and cusec it sent in order to check the reply against them, and they are
	// inside the AP-REQ's encrypted authenticator; readable here, where it was just built, and
	// nowhere afterwards without decrypting it again.
	return NegTokenInit{
		// RFC4178 §3.1 (SHOULD / FULL): the first token has the Kerberos token of the only mechanism, which avoids a
		// round trip.
		MechTypes:      initiatorMechTypes(),
		MechTokenBytes: mtb,
		mechToken:      &mt,
	}, nil
}
