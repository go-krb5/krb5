// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package spnego

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"math/big"
	"slices"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/asn1tools"
	"github.com/go-krb5/krb5/client"
	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/gssapi"
	"github.com/go-krb5/krb5/iana/chksumtype"
	"github.com/go-krb5/krb5/iana/errorcode"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/iana/flags"
	"github.com/go-krb5/krb5/iana/msgtype"
	"github.com/go-krb5/krb5/krberror"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/service"
	"github.com/go-krb5/krb5/types"
)

// KRB5Token context token implementation for GSSAPI.
type KRB5Token struct {
	OID      asn1.ObjectIdentifier
	tokID    []byte
	APReq    messages.APReq
	APRep    messages.APRep
	KRBError messages.KRBError
	settings *service.Settings
	context  context.Context
	key      types.EncryptionKey

	apRepSeqNum    int64
	apRepSeqNumSet bool
	acceptorSubkey types.EncryptionKey
}

func (m *KRB5Token) contextKey() (types.EncryptionKey, error) {
	if len(m.key.KeyValue) > 0 {
		return m.key, nil
	}

	if len(m.APReq.Authenticator.SubKey.KeyValue) > 0 {
		return m.APReq.Authenticator.SubKey, nil
	}

	if len(m.APReq.Ticket.DecryptedEncPart.Key.KeyValue) > 0 {
		return m.APReq.Ticket.DecryptedEncPart.Key, nil
	}

	return types.EncryptionKey{}, errors.New("the KRB5 context has no established key")
}

// Marshal a KRB5Token into a slice of bytes.
func (m *KRB5Token) Marshal() ([]byte, error) {
	b, _ := asn1tools.Marshal(m.OID)
	b = append(b, m.tokID...)

	var (
		tb  []byte
		err error
	)

	switch hex.EncodeToString(m.tokID) {
	case TOK_ID_KRB_AP_REQ:
		tb, err = m.APReq.Marshal()
		if err != nil {
			return []byte{}, fmt.Errorf("error marshalling AP_REQ for MechToken: %w", err)
		}
	case TOK_ID_KRB_AP_REP:
		// The acceptor's half of mutual authentication (see accept_reply.go). Unmarshalling one is
		// still the client-side gap it always was; producing one is what an acceptor needs.
		tb, err = m.APRep.Marshal()
		if err != nil {
			return []byte{}, fmt.Errorf("error marshalling AP_REP for MechToken: %w", err)
		}
	case TOK_ID_KRB_ERROR:
		// RFC4120 §3.2.3 (MAY / NONE): an error could be sent to the client in the protocol of the application. It
		// cannot be made into a token, so the client is not told the reason.
		//
		// RFC1964 §1.1.2 (INFO / PARTIAL): a request that asked for mutual authentication and fails is answered with a
		// KRB_ERROR. An acceptor cannot send one.
		return []byte{}, errors.New("marshal of KRB_ERROR GSSAPI MechToken not supported by krb5")
	}

	if err != nil {
		return []byte{}, fmt.Errorf("error mashalling kerberos message within mech token: %w", err)
	}

	b = append(b, tb...)

	// RFC4121 §4.1 (MUST / FULL): every token has the framing of the GSS-API and a token identifier.
	// RFC1964 §1.1 (MUST / FULL): every token has the framing of the GSS-API and a token identifier.
	// RFC2743 §3.1 (INFO / FULL): the token starts with the identifier of the mechanism.
	// RFC2743 §1.1.2 (INFO / FULL): the token starts with the identifier of the mechanism.
	return asn1tools.AddASNAppTag(b, 0), nil
}

// Unmarshal a KRB5Token.
func (m *KRB5Token) Unmarshal(b []byte) error {
	var oid asn1.ObjectIdentifier

	r, err := asn1.UnmarshalWithParams(b, &oid, fmt.Sprintf("application,explicit,tag:%v", 0))
	if err != nil {
		return fmt.Errorf("error unmarshalling KRB5Token OID: %w", err)
	}

	// ASVS v5.0.0-9.2.2 (L2 / FULL): a token of another mechanism is refused.
	if !isKerberosMech(oid) {
		return fmt.Errorf("error unmarshalling KRB5Token, OID is %s not %s or %s",
			oid.String(), gssapi.OIDKRB5.OID().String(), gssapi.OIDMSLegacyKRB5.OID().String())
	}

	m.OID = oid

	// ASVS v5.0.0-1.4.1 (L2 / FULL): the length is checked before the data is read.
	if len(r) < 2 {
		return fmt.Errorf("krb5token too short")
	}

	m.tokID = r[0:2]
	switch hex.EncodeToString(m.tokID) {
	case TOK_ID_KRB_AP_REQ:
		var a messages.APReq

		err = a.Unmarshal(r[2:])
		if err != nil {
			return fmt.Errorf("error unmarshalling KRB5Token AP_REQ: %w", err)
		}

		m.APReq = a
	case TOK_ID_KRB_AP_REP:
		var a messages.APRep

		err = a.Unmarshal(r[2:])
		if err != nil {
			return fmt.Errorf("error unmarshalling KRB5Token AP_REP: %w", err)
		}

		m.APRep = a
	case TOK_ID_KRB_ERROR:
		var a messages.KRBError

		err = a.Unmarshal(r[2:])
		if err != nil {
			return fmt.Errorf("error unmarshalling KRB5Token KRBError: %w", err)
		}

		m.KRBError = a
	}

	return nil
}

func (m *KRB5Token) unmarshalInitial(b []byte, settings *service.Settings) error {
	// RFC4121 §4.1 (MUST / FULL): a token without the framing is refused unless AcceptUnframedAPReq is given.
	if settings == nil || !settings.AcceptUnframedAPReq() {
		return m.Unmarshal(b)
	}

	// Interoperability with Impacket when allowed, not RFC 4121 Section 4.1, which has all tokens framed:
	// https://www.rfc-editor.org/rfc/rfc4121#section-4.1
	var req messages.APReq
	if err := req.Unmarshal(b); err != nil {
		return m.Unmarshal(b)
	}

	tokID, err := hex.DecodeString(TOK_ID_KRB_AP_REQ)
	if err != nil {
		return err
	}

	m.OID, m.tokID, m.APReq = gssapi.OIDKRB5.OID(), tokID, req

	return nil
}

// Verify a KRB5Token.
//
// ASVS v5.0.0-9.1.1 (L1 / FULL): an AP-REQ is verified before the client in it counts as authenticated.
// ASVS v5.0.0-9.2.2 (L2 / FULL): every other type of token fails, so none can be used in place of an AP-REQ.
func (m *KRB5Token) Verify() (bool, gssapi.Status) {
	switch hex.EncodeToString(m.tokID) {
	case TOK_ID_KRB_AP_REQ:
		ok, creds, err := service.VerifyAPREQ(&m.APReq, m.settings)
		if err != nil {
			// RFC 2743 Section 2.2.2 separates a credential presented over the wrong channel from a malformed
			// token. Reporting a channel binding failure as a defective token would leave the initiator unable to
			// tell the two apart, and unable to tell that it is the channel rather than its credential at fault.
			//
			// RFC2743 §1.1.6 (INFO / FULL): channel bindings that don't match have a status of their own.
			if errors.Is(err, service.ErrBadChannelBinding) {
				return false, gssapi.Status{Code: gssapi.StatusBadBindings, Message: err.Error()}
			}

			// RFC 2743 defines no GSS-API status more specific than a defective token for a delegated credential
			// this acceptor could not read, so this maps to the same StatusDefectiveToken as the fallback below.
			// The branch is kept explicit, matching ErrBadChannelBinding above, so that a future status more
			// specific than "defective token" has one place to be added without re-deriving which sentinel means
			// what.
			if errors.Is(err, service.ErrBadDelegation) {
				return false, gssapi.Status{Code: gssapi.StatusDefectiveToken, Message: err.Error()}
			}

			// RFC2743 §2.2.2 (INFO / PARTIAL): every other failure is a defective token. An expired ticket or a replay
			// doesn't get the status it should have.
			return false, gssapi.Status{Code: gssapi.StatusDefectiveToken, Message: err.Error()}
		}

		if !ok {
			return false, gssapi.Status{Code: gssapi.StatusDefectiveCredential, Message: "KRB5_AP_REQ token not valid"}
		}

		if err = m.verifyChecksumType(); err != nil {
			return false, gssapi.Status{Code: gssapi.StatusDefectiveToken, Message: err.Error()}
		}

		m.context = context.Background()
		m.context = context.WithValue(m.context, CTXKey, creds)

		return true, gssapi.Status{Code: gssapi.StatusComplete}
	case TOK_ID_KRB_AP_REP:
		// Client side
		// TODO how to verify the AP_REP - not yet implemented.
		//
		// ASVS v5.0.0-16.5.3 (L2 / FULL): an AP-REP isn't supported here, and fails.
		return false, gssapi.Status{Code: gssapi.StatusFailure, Message: "verifying an AP_REP is not currently supported by krb5"}
	case TOK_ID_KRB_ERROR:
		// MS-KILE §3.2.5.8 (INFO / NONE): after a KRB_AP_ERR_SKEW the client does not try again with the time of the
		// server.
		if m.KRBError.MsgType != msgtype.KRB_ERROR {
			return false, gssapi.Status{Code: gssapi.StatusDefectiveToken, Message: "KRB5_Error token not valid"}
		}

		// A KRB_ERROR is the peer reporting that it could not authenticate the exchange, so it never
		// authenticates anyone and no context is established for it. RFC 2743 Section 2.2.1 has an acceptor
		// establish one only on GSS_S_COMPLETE. The status stays StatusUnavailable, which is what separates a
		// peer that answered with an error from a token that could not be read at all.
		return false, gssapi.Status{Code: gssapi.StatusUnavailable, Message: m.KRBError.Error()}
	}

	// RFC4121 §4.1 (MUST / NONE): an unknown token has to be answered with a KRB_ERROR with KRB_AP_ERR_MSG_TYPE, and
	// the status GSS_S_CONTINUE_NEEDED. It isn't answered, and the status is a defective token.
	return false, gssapi.Status{Code: gssapi.StatusDefectiveToken, Message: "unknown TOK_ID in KRB5 token"}
}

// ASVS v5.0.0-2.2.1 (L1 / FULL): a token without the checksum is refused, unless AcceptMissingGSSAPIChecksum is used.
func (m *KRB5Token) verifyChecksumType() error {
	// Interoperability with Apache Kerby when allowed, not RFC 4121 Section 4.1.1, which requires the checksum:
	// https://www.rfc-editor.org/rfc/rfc4121#section-4.1.1
	//
	// MS-KILE §3.4.5 (INFO / PARTIAL): a request without a checksum is refused, as in RFC 4121. With
	// AcceptMissingGSSAPIChecksum it is treated as one without flags.
	if m.settings != nil && m.settings.AcceptMissingGSSAPIChecksum() {
		return nil
	}

	// RFC4121 §4.1.1 (MUST / FULL): the authenticator has to have a checksum of type 0x8003 with at least 24 octets,
	// unless AcceptMissingGSSAPIChecksum is given.
	// RFC1964 §1.1.1 (MUST / FULL): the authenticator has to have a checksum of type 0x8003 with at least 24 octets,
	// unless AcceptMissingGSSAPIChecksum is given.
	if cksum := m.APReq.Authenticator.Cksum; cksum.CksumType != chksumtype.GSSAPI || len(cksum.Checksum) < gssapi.ChecksumMinLen {
		return messages.NewKRBError(m.APReq.Ticket.SName, m.APReq.Ticket.Realm, errorcode.KRB_AP_ERR_INAPP_CKSUM, "authenticator does not contain a GSSAPI checksum")
	}

	return nil
}

// IsAPReq tests if the MechToken contains an AP_REQ.
func (m *KRB5Token) IsAPReq() bool {
	return hex.EncodeToString(m.tokID) == TOK_ID_KRB_AP_REQ
}

// IsAPRep tests if the MechToken contains an AP_REP.
func (m *KRB5Token) IsAPRep() bool {
	return hex.EncodeToString(m.tokID) == TOK_ID_KRB_AP_REP
}

// IsKRBError tests if the MechToken contains an KRB_ERROR.
func (m *KRB5Token) IsKRBError() bool {
	return hex.EncodeToString(m.tokID) == TOK_ID_KRB_ERROR
}

// Context returns the KRB5 token's context which will contain any verify user identity information.
func (m *KRB5Token) Context() context.Context {
	return m.context
}

// KRB5TokenOption configures optional content of a KRB5Token.
type KRB5TokenOption func(*krb5TokenOptions)

// MS-KILE §3.2.1 (MUST / PARTIAL): the application can set the channel binding, delegation, mutual authentication, and
// replay and sequence detection. There is no datagram style and no unverified target name.
type krb5TokenOptions struct {
	channelBinding                *gssapi.ChannelBinding
	delegation                    bool
	mutual                        bool
	sequence                      bool
	onBehalfOf                    *client.Impersonation
	subkey                        bool
	apRepUnderSubkey              bool
	acceptorSequenceFromInitiator bool
	unframedAPRep                 bool
}

// ChannelBinding configures the GSS-API channel binding to bind the AP_REQ to. The hash of the binding is carried in
// the Bnd field of the authenticator checksum described by RFC 4121 Section 4.1.1.
//
// A nil binding means no channel bindings, which is the default.
//
//	cb, err := gssapi.NewChannelBindingTLSServerEndPointFromState(&state)
//	s := SPNEGOClient(cl, spn, ChannelBinding(cb)).
//
// ASVS v5.0.0-12.3.5 (L3 / PARTIAL): authentication isn't bound to the TLS connection unless this is used, and can then
// be relayed.
func ChannelBinding(cb *gssapi.ChannelBinding) KRB5TokenOption {
	return func(o *krb5TokenOptions) {
		o.channelBinding = cb
	}
}

// Delegation requests credential delegation: the AP_REQ will carry a forwarded ticket-granting ticket in the Deleg
// field of the authenticator checksum described by RFC 4121 Section 4.1.1, letting the service act as the client.
//
// This requires a forwardable TGT. Set forwardable = true in the libdefaults section of krb5.conf before
// authenticating, or the KDC will refuse to issue the forwarded ticket; this library defaults it to false.
//
// Delegation grants the service complete use of the client's identity, as RFC 4120 Section 2.6 describes. Request
// it only against services trusted with that.
//
//	s := SPNEGOClient(cl, spn, Delegation()).
//
// ASVS v5.0.0-13.2.2 (L2 / PARTIAL): this also delegates to a service that the KDC doesn't mark as trusted. Use
// gssapi.ContextFlagDelegPolicy with NewKRB5TokenAPREQ to have the KDC decide. Without either nothing is delegated.
func Delegation() KRB5TokenOption {
	return func(o *krb5TokenOptions) {
		o.delegation = true
	}
}

// MutualAuthentication asks the service to prove who it is: the AP_REQ carries GSS_C_MUTUAL_FLAG in the authenticator
// checksum described by RFC 4121 Section 4.1.1 and the MUTUAL-REQUIRED AP option of RFC 4120 Section 5.5.1, and the
// service answers with an AP_REP, which SPNEGO.VerifyMutual checks.
//
// The AP option is the half an MIT krb5 acceptor reads: without it gss_accept_sec_context produces no AP_REP, and an
// initiator waiting for one has nothing to verify. This library's acceptor reads either, see
// SPNEGOToken.ResponseToken, and answers an AP_REQ carrying neither with no AP_REP.
//
//	s := SPNEGOClient(cl, spn, MutualAuthentication()).
//
// ASVS v5.0.0-12.3.5 (L3 / PARTIAL): Kerberos only authenticates the client unless this is used.
// MS-SPNG §3.3.3 (MUST / PARTIAL): the client has to ask for mutual authentication. It only does if this is used.
func MutualAuthentication() KRB5TokenOption {
	return func(o *krb5TokenOptions) {
		o.mutual = true
	}
}

// SequenceDetection requests replay and sequence detection for protocols
// that exchange ordered, protected messages after context establishment.
// It sets GSS_C_REPLAY_FLAG and GSS_C_SEQUENCE_FLAG in the authenticator checksum (RFC 4121 Section 4.1.1.1).
// It does not change how the session checks incoming messages.
func SequenceDetection() KRB5TokenOption {
	return func(o *krb5TokenOptions) {
		o.sequence = true
	}
}

// OnBehalfOf makes the AP_REQ authenticate as the principal imp was obtained for, with the ticket and session key
// client.Client.Impersonate returned, rather than as the client itself.
//
// The ticket is in that principal's name, so the authenticator has to be too: RFC 4120 Section 3.2.3 has the service
// reject an authenticator whose client differs from the ticket's with KRB_AP_ERR_BADMATCH. The service sees the
// principal, and in the PAC the service that asked for it, just as if the principal had authenticated in person.
//
// An initiator given this option uses the impersonated ticket instead of requesting one, and refuses when it was
// issued for a different service than the one the context is for. Delegation cannot be combined with it: a
// forwarded TGT exists only for a principal that holds its own.
//
//	imp, err := cl.Impersonate(user, realm, spn)
//	s := SPNEGOClient(cl, spn, OnBehalfOf(imp)).
func OnBehalfOf(imp client.Impersonation) KRB5TokenOption {
	return func(o *krb5TokenOptions) {
		o.onBehalfOf = &imp
	}
}

// InitiatorSubkey sends a new random key in the authenticator, which protects the messages of this context instead of the
// session key of the ticket unless the acceptor sends one of its own. None is sent unless this is given.
//
// Both behaviors meet the specification. RFC 4121 Section 2 says "if the initiator asserts a subkey in the AP-REQ message,
// the base key is this subkey; if the initiator does not assert a subkey, the base key is the session key in the service
// ticket", https://www.rfc-editor.org/rfc/rfc4121#section-2
//
// ASVS v5.0.0-11.3.4 (L3 / PARTIAL): without this option, all contexts of a ticket count their messages with the same
// key, unless the acceptor sends a subkey.
//
// RFC7802 §5 (INFO / PARTIAL): an initiator should always send a subkey. It doesn't unless this is given.
func InitiatorSubkey() KRB5TokenOption {
	return func(o *krb5TokenOptions) {
		o.subkey = true
	}
}

// AcceptAPRepUnderSubkey makes [SPNEGO.VerifyMutual] accept an AP-REP that is encrypted with the subkey of the initiator. It
// includes InitiatorSubkey. Unless it is given, only one that is encrypted with the session key of the ticket is accepted.
//
// This is an interoperability option, not part of the specification. RFC 4120 Section 3.2.5 says that "for encrypting the
// KRB_AP_REP message, the sub-session key is not used, even if it is present in the Authentication",
// https://www.rfc-editor.org/rfc/rfc4120#section-3.2.5
//
// Apache Kerby encrypts it with the subkey, and fails if there is none. It also sends the subkey back, but its messages
// don't have the flag AcceptorSubkey of RFC 4121 Section 4.2.2, https://www.rfc-editor.org/rfc/rfc4121#section-4.2.2, so
// one that is the same as the initiator's isn't taken for one of the acceptor. The acceptor is authenticated all the same: the
// subkey is sent encrypted with the session key, which only the acceptor can get from the ticket.
func AcceptAPRepUnderSubkey() KRB5TokenOption {
	return func(o *krb5TokenOptions) {
		o.subkey, o.apRepUnderSubkey = true, true
	}
}

// AcceptorSequenceFromInitiator makes [SPNEGO.NewSecurityLayerSession] expect the messages of the acceptor to start from the
// sequence number of the initiator. Unless it is given, they have to start from the one in the AP-REP.
//
// This is an interoperability option, not part of the specification. RFC 4120 Section 5.5.1 says "when included in
// the AP-REP message, the initial sequence number is that for messages from the server to the client",
// https://www.rfc-editor.org/rfc/rfc4120#section-5.5.1
//
// Apache Kerby sends 0 there, and starts from the number of the initiator. With RC4-HMAC both ends then encrypt with the same
// keystream, so gssapi.ErrSharedKeystream is returned unless gssapi.AllowSharedKeystream is given.
func AcceptorSequenceFromInitiator() KRB5TokenOption {
	return func(o *krb5TokenOptions) {
		o.acceptorSequenceFromInitiator = true
	}
}

// AcceptUnframedAPRep makes [SPNEGO.VerifyMutual] accept an AP-REP on its own, without the framing of the GSS-API and of
// SPNEGO. Unless it is given, such a reply is refused.
//
// This is an interoperability option, not part of the specification. RFC 4121 Section 4.1 says that "all context
// establishment tokens emitted by the Kerberos Version 5 GSS-API mechanism SHALL have the framing",
// https://www.rfc-editor.org/rfc/rfc4121#section-4.1, and RFC 4178 Section 4.2 has the acceptor answer with a NegTokenResp,
// https://www.rfc-editor.org/rfc/rfc4178#section-4.2
//
// Kerberos.NET gives services the AP-REP in this form. It is verified like any other, but the mechanisms that were
// negotiated can't be, as there is no mechListMIC.
func AcceptUnframedAPRep() KRB5TokenOption {
	return func(o *krb5TokenOptions) {
		o.unframedAPRep = true
	}
}

func newKRB5TokenOptions(opts ...KRB5TokenOption) *krb5TokenOptions {
	o := new(krb5TokenOptions)

	for _, opt := range opts {
		opt(o)
	}

	return o
}

func (o *krb5TokenOptions) withSequenceFlags(flags []int) []int {
	// RFC4121 §4.1.1.1 (MUST / PARTIAL): the flags have to be set when these services are active. A session always
	// detects replays, but the flags are only set with SequenceDetection.
	if !o.sequence {
		return flags
	}

	// The caller may reuse the backing array, including its spare capacity.
	return append(slices.Clone(flags), gssapi.ContextFlagReplay, gssapi.ContextFlagSequence)
}

// NewKRB5TokenAPREQ creates a new KRB5 token with AP_REQ.
//
// Delegation is requested either by the Delegation option or by gssapi.ContextFlagDeleg in flagsGSSAPI; the two are
// reconciled here, which is the single place every caller passes through. Folding the option into the flags in a
// caller instead would leave this entry point silently ignoring it and returning a non-delegating token to a caller
// that believed it had delegated.
//
// Mutual authentication is reconciled the same way, and in both directions: requested by the MutualAuthentication
// option, by gssapi.ContextFlagMutual in flagsGSSAPI or by flags.APOptionMutualRequired in optionsAP, the token
// carries both the checksum flag and the AP option. RFC 4121 carries the request in both, and acceptors differ in
// which one they read, so a token carrying one of them asks some acceptors and not others.
//
// With gssapi.ContextFlagAnon the error is gssapi.ErrNotAnonymous unless the client is anonymous, such as one of
// client.NewAnonymous. The flag doesn't make a client anonymous, and isn't sent.
func NewKRB5TokenAPREQ(cl *client.Client, tkt messages.Ticket, sessionKey types.EncryptionKey, flagsGSSAPI []int, optionsAP []int, opts ...KRB5TokenOption) (KRB5Token, error) {
	// TODO consider providing the SPN rather than the specific tkt and key and get these from the krb client.
	var m KRB5Token

	m.OID = gssapi.OIDKRB5.OID()
	tb, _ := hex.DecodeString(TOK_ID_KRB_AP_REQ)
	m.tokID = tb

	opt := newKRB5TokenOptions(opts...)

	flagsGSSAPI = opt.withSequenceFlags(flagsGSSAPI)

	if opt.delegation && !delegationFlagged(flagsGSSAPI) {
		// Copied rather than appended in place: flagsGSSAPI belongs to the caller and may have spare capacity.
		flagsGSSAPI = append(append([]int(nil), flagsGSSAPI...), gssapi.ContextFlagDeleg)
	}

	// RFC4120 §3.2.2 (MAY / PARTIAL): MutualAuthentication asks for mutual authentication. The use of a session key
	// based ticket is only asked for if the caller gives the option.
	// RFC4120 §3.2.6 (SHOULD / PARTIAL): applications that need privacy or integrity should use the reply of the
	// server. It is not asked for by default.
	//
	// RFC1964 §1.1.2 (INFO / FULL): mutual authentication is asked for with the AP option and with the flag.
	// RFC2744 §4.2 (INFO / FULL): mutual authentication is only performed if the application asks for it.
	if opt.mutual || mutualFlagged(flagsGSSAPI) || mutualRequired(optionsAP) {
		// Copied for the same reason as above: both slices belong to the caller.
		if !mutualFlagged(flagsGSSAPI) {
			flagsGSSAPI = append(append([]int(nil), flagsGSSAPI...), gssapi.ContextFlagMutual)
		}

		// MS-KILE §3.2.5.1 (INFO / FULL): MUTUAL-REQUIRED is set when mutual authentication is asked for.
		if !mutualRequired(optionsAP) {
			optionsAP = append(append([]int(nil), optionsAP...), flags.APOptionMutualRequired)
		}
	}

	crealm, cname, err := opt.identity(cl, flagsGSSAPI)
	if err != nil {
		return m, err
	}

	auth, err := krb5TokenAuthenticator(cl, crealm, cname, tkt, sessionKey, flagsGSSAPI, opt.channelBinding)
	if err != nil {
		return m, err
	}

	// RFC4120 §3.2.6 (INFO / PARTIAL): a subkey should also have entropy from the session key. It is only made from
	// random numbers.
	if opt.subkey {
		if auth.SubKey, err = randomKey(sessionKey.KeyType); err != nil {
			return m, fmt.Errorf("spnego: generate the initiator subkey: %w", err)
		}
	}

	APReq, err := messages.NewAPReq(
		tkt,
		sessionKey,
		auth,
	)
	if err != nil {
		return m, err
	}

	// RFC4120 §3.7 (MUST / NONE): USE-SESSION-KEY has to be set for a user-to-user ticket. It is not set by itself, so
	// the caller has to give the option.
	for _, o := range optionsAP {
		types.SetFlag(&APReq.APOptions, o)
	}

	m.APReq = APReq
	m.key = sessionKey

	return m, nil
}

func newAuthenticatorChksum(flags []int, cb *gssapi.ChannelBinding, deleg []byte) ([]byte, error) {
	// RFC4121 §4.1.1 (MUST / FULL): no extensions are sent, as none are supported.
	// RFC6542 §3 (MUST / PARTIAL): Bnd is populated but Exts isn't.
	// RFC6542 §3.2 (MUST / NONE): the extension for channel bindings isn't sent, and Bnd cannot be set to all ones
	// instead.
	// MS-KILE §3.2.5.2 (INFO / FULL): the flags are those of the options and of the caller, who can also set the ones
	// for the DCE style, identify and extended errors.
	c := gssapi.AuthenticatorChecksum{
		Bnd:   cb.Bnd(),
		Deleg: deleg,
	}

	for _, i := range flags {
		// RFC5896 §4 (INFO / NONE): the policy flag must not be sent. It is, as the checksum may have the flags of
		// vendors.
		c.Flags |= uint32(i) //nolint:gosec // G115: the GSS-API context flags are small positive constants.
	}

	return c.Marshal()
}

func krb5TokenAuthenticator(cl *client.Client, crealm string, cname types.PrincipalName, tkt messages.Ticket, sessionKey types.EncryptionKey, flags []int, cb *gssapi.ChannelBinding) (types.Authenticator, error) {
	// RFC 4121 Section 4.1.1.
	//
	// RFC4120 §3.2.2 (MUST / FULL): every token has a new authenticator.
	// RFC4537 §3 (SHOULD / NONE): a client that prefers another encryption type than that of the session key should
	// send a list. It never does.
	//
	// RFC4121 §4.1.1 (MUST / PARTIAL): the sequence number is included, unless the random number is zero. The encoder
	// leaves that out.
	// RFC1964 §1.1.1 (MUST / PARTIAL): the sequence number is included, unless the random number is zero. The encoder
	// leaves that out.
	auth, err := types.NewAuthenticator(crealm, cname)
	if err != nil {
		return auth, krberror.Errorf(err, krberror.KRBMsgError, "error generating new authenticator")
	}

	var deleg []byte

	if delegationRequested(cl, tkt, flags) {
		if deleg, err = delegatedCredential(cl, tkt, sessionKey); err != nil {
			return auth, err
		}
	}

	chksum, err := newAuthenticatorChksum(flags, cb, deleg)
	if err != nil {
		return auth, err
	}

	// RFC4121 §4.1.1 (MUST / FULL): the checksum is included and has the type 0x8003.
	auth.Cksum = types.Checksum{
		CksumType: chksumtype.GSSAPI,
		Checksum:  chksum,
	}

	// MS-KILE Section 3.2.5.2 has a client that supplies channel bindings also advertise KERB_AP_OPTIONS_CBT in
	// the authenticator's authorization data, which is how a Windows acceptor with ApplicationRequiresCBT tells a
	// binding-capable client from one predating the feature. The Bnd field alone does not carry that: an unbound
	// request and a request from a client that cannot bind at all look identical there.
	if cb != nil {
		// MS-KILE §3.2.5.8 (INFO / PARTIAL): with a channel binding the client announces KERB_AP_OPTIONS_CBT. The
		// loopback data, token restrictions, client target and the flag for an unverified target name are not sent.
		// MS-KILE §3.2.5.8 (MUST / FULL): the type 145 is not sent.
		if auth.AuthorizationData, err = types.ADAPOptions(types.ADAPOptionsCBT).AuthorizationData(); err != nil {
			return auth, krberror.Errorf(err, krberror.EncodingError, "error generating authenticator authorization data")
		}
	}

	return auth, nil
}

func delegationRequested(cl *client.Client, tkt messages.Ticket, flags []int) bool {
	deleg, policy := delegationFlags(flags)

	// ContextFlagDelegPolicy asks that the KDC's opinion be honored, so wherever it appears the ticket decides.
	// MIT differs here: because its flag mask sets GSS_C_DELEG_FLAG unconditionally, a caller passing both flags
	// delegates whether or not the ticket permits it, and only its enforce_ok_as_delegate configuration, which
	// replaces one flag with the other, produces the gate. A caller that names the policy flag at all has asked
	// for the gate, so honoring it is the reading that cannot surprise anyone into over-delegating.
	//
	// RFC4120 §2.8 (INFO / PARTIAL): the flag is only considered with ContextFlagDelegPolicy. Without that the
	// credentials are delegated whether the KDC has set it or not.
	//
	// RFC5896 §3 (SHOULD / FULL): with the policy flag, the identity is delegated if the KDC recommends it.
	// RFC5896 §5 (MUST / FULL): the service ticket and all cross-realm tickets on the way to it have to have
	// OK-AS-DELEGATE.
	// RFC5896 §5 (INFO / NONE): with both flags, delegation is unconditional. Here the ticket decides, so that no more
	// is delegated than expected. If it doesn't allow it, the token cannot be made.
	// MS-KILE §3.2.5.1 (INFO / PARTIAL): only with ContextFlagDelegPolicy is the TGT kept back from a service without
	// OK-AS-DELEGATE.
	if policy {
		// ASVS v5.0.0-13.2.2 (L2 / FULL): with this flag, the identity is only delegated to services that the KDC
		// trusts with it.
		return cl.OKAsDelegateTicket(tkt)
	}

	// RFC2743 §1.2.9 (INFO / FULL): the identity is only delegated if the application asks for it.
	// RFC2744 §4.1 (INFO / FULL): the identity is only delegated if the application asks for it.
	return deleg
}

func delegationFlagged(flags []int) bool {
	deleg, policy := delegationFlags(flags)

	return deleg || policy
}

func (o *krb5TokenOptions) identity(cl *client.Client, contextFlags []int) (crealm string, cname types.PrincipalName, err error) {
	cname, crealm = cl.Principal()

	if imp := o.onBehalfOf; imp != nil {
		if delegationFlagged(contextFlags) {
			return "", cname, errors.New("a ticket obtained on behalf of another principal cannot carry a delegated credential: only a principal holding its own TGT can forward it")
		}

		crealm, cname = imp.CRealm, imp.CName
	}

	return crealm, cname, verifyAnonymity(contextFlags, crealm, cname)
}

// RFC8062 §6 (MUST / FULL): there is no token for an initiator that asked for anonymity and has an identity.
// RFC2743 §1.2.5 (INFO / PARTIAL): an initiator with an anonymous ticket can ask to be anonymous. One with another ticket
// gets an error, as no anonymous ticket is requested for it.
// RFC2744 §4.4 (INFO / PARTIAL): an initiator with an anonymous ticket can ask to be anonymous. One with another ticket gets
// an error, as no anonymous ticket is requested for it.
func verifyAnonymity(contextFlags []int, crealm string, cname types.PrincipalName) error {
	asked := slices.ContainsFunc(contextFlags, func(i int) bool { return i&gssapi.ContextFlagAnon != 0 })
	if asked && (crealm != types.AnonymousRealm || !cname.IsAnonymous()) {
		return gssapi.ErrNotAnonymous
	}

	return nil
}

func mutualFlagged(contextFlags []int) bool {
	for _, i := range contextFlags {
		if i&gssapi.ContextFlagMutual != 0 {
			return true
		}
	}

	return false
}

func mutualRequired(optionsAP []int) bool {
	return slices.Contains(optionsAP, flags.APOptionMutualRequired)
}

func delegationFlags(flags []int) (deleg, policy bool) {
	for _, i := range flags {
		if i&gssapi.ContextFlagDeleg != 0 {
			deleg = true
		}

		if i&gssapi.ContextFlagDelegPolicy != 0 {
			policy = true
		}
	}

	return deleg, policy
}

func delegatedCredential(cl *client.Client, tkt messages.Ticket, sessionKey types.EncryptionKey) ([]byte, error) {
	ftgt, dep, err := cl.ForwardedTGT(tkt.SName, sessionKey)
	if err != nil {
		return nil, fmt.Errorf("error obtaining a forwarded TGT to delegate: %w", err)
	}

	cname, crealm := cl.Principal()
	info := messages.NewKrbCredInfo(dep, cname, crealm)

	// RFC4120 §3.6.1 (INFO / FULL): the credentials are encrypted with the session key of the ticket.
	//
	// RFC4121 §4.1.1 (MUST / FULL): the credential is encrypted in the session key of the ticket.
	cred, err := messages.NewKRBCred([]messages.Ticket{ftgt}, []messages.KrbCredInfo{info}, sessionKey)
	if err != nil {
		return nil, fmt.Errorf("error building the KRB_CRED to delegate: %w", err)
	}

	b, err := cred.Marshal()
	if err != nil {
		return nil, fmt.Errorf("error marshalling the KRB_CRED to delegate: %w", err)
	}

	return b, nil
}

func isKerberosMech(oid asn1.ObjectIdentifier) bool {
	// RFC4178 §C (INFO / FULL): the incorrect OID of Windows 2000 is accepted for Kerberos as well.
	// MS-KILE §1.9.1 (INFO / FULL): this is the OID of Kerberos.
	// MS-KILE §3.1.1.7 (INFO / FULL): the truncated OID is accepted as well.
	return oid.Equal(gssapi.OIDKRB5.OID()) || oid.Equal(gssapi.OIDMSLegacyKRB5.OID())
}

func kerberosMechIndex(mechTypes []asn1.ObjectIdentifier) int {
	for i, m := range mechTypes {
		// RFC4178 §6 (MAY / FULL): an OID that is not a mechanism, or not one that is known, is skipped.
		if isKerberosMech(m) {
			return i
		}
	}

	return -1
}

func (m *KRB5Token) apRepSequenceNumber() (int64, error) {
	if m.apRepSeqNumSet {
		return m.apRepSeqNum, nil
	}

	// ASVS v5.0.0-11.3.4 (L3 / PARTIAL): the number is random, so contexts with the same key seldom start from the same
	// one, but it only has 30 bits.
	// RFC4120 §3.2.4 (SHOULD / FULL): the sequence number is random.
	n, err := rand.Int(rand.Reader, big.NewInt(math.MaxUint32))
	if err != nil {
		return 0, fmt.Errorf("spnego: generate the acceptor sequence number: %w", err)
	}

	// Kept to 30 bits as for the authenticator, for peers that encode sequence numbers as signed.
	m.apRepSeqNum, m.apRepSeqNumSet = n.Int64()&0x3fffffff, true

	return m.apRepSeqNum, nil
}

func (m *KRB5Token) acceptorSequenceNumber() (int64, error) {
	if mutualRequested(m) {
		return m.apRepSequenceNumber()
	}

	return m.APReq.Authenticator.SeqNumber, nil
}

func (m *KRB5Token) assertedSubkey() (types.EncryptionKey, error) {
	if len(m.acceptorSubkey.KeyValue) > 0 {
		return m.acceptorSubkey, nil
	}

	// Asserting a subkey is optional, https://www.rfc-editor.org/rfc/rfc4121#section-2, and is done only when the
	// service is configured to and the AP-REQ asks for the AP-REP that carries it.
	//
	// RFC4121 §2 (MAY / FULL): the acceptor sends a subkey if AssertAcceptorSubkey is given.
	if m.settings == nil || !m.settings.AssertAcceptorSubkey() || !mutualRequested(m) {
		return types.EncryptionKey{}, nil
	}

	base := m.APReq.Authenticator.SubKey
	if len(base.KeyValue) == 0 {
		base = m.APReq.Ticket.DecryptedEncPart.Key
	}

	if len(base.KeyValue) == 0 {
		return types.EncryptionKey{}, errors.New("spnego: the ticket carries no session key; verify the AP-REQ before answering it")
	}

	// RFC 4121 tokens are only required of the newer encryption types, https://www.rfc-editor.org/rfc/rfc4121#section-1,
	// and MIT krb5 asserts no subkey for the older ones.
	//
	// RFC4757 §6 (INFO / PARTIAL): a subkey of the client is used, but the service neither returns it nor suggests its
	// own for RC4. The library never proposes a weaker encryption type.
	if !acceptorSubkeyEType(base.KeyType) {
		return types.EncryptionKey{}, nil
	}

	// RFC4120 §3.2.4 (MAY / FULL): the reply has a subkey if AssertAcceptorSubkey is used.
	// RFC4537 §3 (MUST / NONE): if the client sends a list with an encryption type that the server prefers, the subkey
	// has to be of that type. The list is not read, and the type stays that of the subkey of the client or the session
	// key.
	subkey, err := randomKey(base.KeyType)
	if err != nil {
		return types.EncryptionKey{}, fmt.Errorf("spnego: generate the acceptor subkey: %w", err)
	}

	m.acceptorSubkey = subkey

	return m.acceptorSubkey, nil
}

func randomKey(etypeID int32) (types.EncryptionKey, error) {
	e, err := crypto.GetEType(etypeID)
	if err != nil {
		return types.EncryptionKey{}, err
	}

	seed := make([]byte, e.GetKeySeedBitLength()/8)
	// ASVS v5.0.0-11.5.1 (L2 / FULL): the seed is from crypto/rand and as long as the encryption type needs.
	// ASVS v5.0.0-11.6.1 (L2 / FULL): the key is made from the seed as the encryption type specifies.
	if _, err = rand.Read(seed); err != nil {
		return types.EncryptionKey{}, err
	}

	// RFC3961 §3 (MUST / FULL): the key is made from the random seed with random-to-key.
	return types.EncryptionKey{KeyType: etypeID, KeyValue: e.RandomToKey(seed)}, nil
}

func acceptorSubkeyEType(id int32) bool {
	switch id {
	case etypeID.AES128_CTS_HMAC_SHA1_96, etypeID.AES256_CTS_HMAC_SHA1_96,
		etypeID.AES128_CTS_HMAC_SHA256_128, etypeID.AES256_CTS_HMAC_SHA384_192,
		etypeID.CAMELLIA128_CTS_CMAC, etypeID.CAMELLIA256_CTS_CMAC:
		return true
	default:
		return false
	}
}
