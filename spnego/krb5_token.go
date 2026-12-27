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
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/iana/flags"
	"github.com/go-krb5/krb5/iana/msgtype"
	"github.com/go-krb5/krb5/krberror"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/service"
	"github.com/go-krb5/krb5/types"
)

// GSSAPI KRB5 MechToken IDs.
const (
	TOK_ID_KRB_AP_REQ = "0100"
	TOK_ID_KRB_AP_REP = "0200"
	TOK_ID_KRB_ERROR  = "0300"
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

// contextKey returns the key protecting per-message tokens on the context this token establishes, which is what the
// mechListMIC of RFC 4178 Section 5 is computed with.
//
// RFC 4121 Section 4.2.6 signs with the subkey the acceptor asserts when there is one, but the initiator's tokens in
// the same leg as its AP_REQ precede any AP_REP and so never use it. This is the subkey the initiator put in its
// authenticator if it sent one, and the ticket session key otherwise. An initiator holds that key directly; an
// acceptor reads it out of the ticket it decrypted, so this is only meaningful once the AP_REQ has been verified. The
// acceptor's own tokens use assertedSubkey when it returns one.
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
		return []byte{}, errors.New("marshal of KRB_ERROR GSSAPI MechToken not supported by krb5")
	}

	if err != nil {
		return []byte{}, fmt.Errorf("error mashalling kerberos message within mech token: %w", err)
	}

	b = append(b, tb...)

	return asn1tools.AddASNAppTag(b, 0), nil
}

// Unmarshal a KRB5Token.
func (m *KRB5Token) Unmarshal(b []byte) error {
	var oid asn1.ObjectIdentifier

	r, err := asn1.UnmarshalWithParams(b, &oid, fmt.Sprintf("application,explicit,tag:%v", 0))
	if err != nil {
		return fmt.Errorf("error unmarshalling KRB5Token OID: %w", err)
	}

	// ASVS v5.0.0-2.2.1, v5.0.0-9.2.2: A token of another mechanism is refused.
	if !isKerberosMech(oid) {
		return fmt.Errorf("error unmarshalling KRB5Token, OID is %s not %s or %s",
			oid.String(), gssapi.OIDKRB5.OID().String(), gssapi.OIDMSLegacyKRB5.OID().String())
	}

	m.OID = oid

	// ASVS v5.0.0-1.4.1: The length is checked before the data is read.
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

// Verify a KRB5Token.
//
// ASVS v5.0.0-9.1.1, v5.0.0-9.2.2: Only an AP_REQ that has been verified authenticates a client, and every other type
// of token fails.
func (m *KRB5Token) Verify() (bool, gssapi.Status) {
	switch hex.EncodeToString(m.tokID) {
	case TOK_ID_KRB_AP_REQ:
		ok, creds, err := service.VerifyAPREQ(&m.APReq, m.settings)
		if err != nil {
			// RFC 2743 Section 2.2.2 separates a credential presented over the wrong channel from a malformed
			// token. Reporting a channel binding failure as a defective token would leave the initiator unable to
			// tell the two apart, and unable to tell that it is the channel rather than its credential at fault.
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

			return false, gssapi.Status{Code: gssapi.StatusDefectiveToken, Message: err.Error()}
		}

		if !ok {
			return false, gssapi.Status{Code: gssapi.StatusDefectiveCredential, Message: "KRB5_AP_REQ token not valid"}
		}

		m.context = context.Background()
		m.context = context.WithValue(m.context, CTXKey, creds)

		return true, gssapi.Status{Code: gssapi.StatusComplete}
	case TOK_ID_KRB_AP_REP:
		// Client side
		// TODO how to verify the AP_REP - not yet implemented.
		//
		// ASVS v5.0.0-16.5.3: What isn't supported fails.
		return false, gssapi.Status{Code: gssapi.StatusFailure, Message: "verifying an AP_REP is not currently supported by krb5"}
	case TOK_ID_KRB_ERROR:
		if m.KRBError.MsgType != msgtype.KRB_ERROR {
			return false, gssapi.Status{Code: gssapi.StatusDefectiveToken, Message: "KRB5_Error token not valid"}
		}

		// A KRB_ERROR is the peer reporting that it could not authenticate the exchange, so it never
		// authenticates anyone and no context is established for it. RFC 2743 Section 2.2.1 has an acceptor
		// establish one only on GSS_S_COMPLETE. The status stays StatusUnavailable, which is what separates a
		// peer that answered with an error from a token that could not be read at all.
		return false, gssapi.Status{Code: gssapi.StatusUnavailable, Message: m.KRBError.Error()}
	}

	return false, gssapi.Status{Code: gssapi.StatusDefectiveToken, Message: "unknown TOK_ID in KRB5 token"}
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

// krb5TokenOptions holds the resolved options for creating a KRB5Token.
type krb5TokenOptions struct {
	channelBinding *gssapi.ChannelBinding
	delegation     bool
	mutual         bool
	onBehalfOf     *client.Impersonation
}

// ChannelBinding configures the GSS-API channel binding to bind the AP_REQ to. The hash of the binding is carried in
// the Bnd field of the authenticator checksum described by RFC 4121 Section 4.1.1.
//
// A nil binding means no channel bindings, which is the default.
//
//	cb, err := gssapi.NewChannelBindingTLSServerEndPointFromState(&state)
//	s := SPNEGOClient(cl, spn, ChannelBinding(cb)).
//
// DEFAULT MISS ASVS v5.0.0-12.3.5: Authentication should be bound to the TLS connection so that it cannot be relayed.
// It isn't unless this is used.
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
// ASVS v5.0.0-13.2.2: The identity is only delegated when the application asks for it.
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
// DEFAULT MISS ASVS v5.0.0-12.3.5: Both ends should be authenticated. The server isn't unless this is used.
func MutualAuthentication() KRB5TokenOption {
	return func(o *krb5TokenOptions) {
		o.mutual = true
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

// newKRB5TokenOptions resolves the options provided, applying them in order so that the last value wins.
func newKRB5TokenOptions(opts ...KRB5TokenOption) *krb5TokenOptions {
	o := new(krb5TokenOptions)

	for _, opt := range opts {
		opt(o)
	}

	return o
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
func NewKRB5TokenAPREQ(cl *client.Client, tkt messages.Ticket, sessionKey types.EncryptionKey, flagsGSSAPI []int, optionsAP []int, opts ...KRB5TokenOption) (KRB5Token, error) {
	// TODO consider providing the SPN rather than the specific tkt and key and get these from the krb client.
	var m KRB5Token

	m.OID = gssapi.OIDKRB5.OID()
	tb, _ := hex.DecodeString(TOK_ID_KRB_AP_REQ)
	m.tokID = tb

	opt := newKRB5TokenOptions(opts...)

	if opt.delegation && !delegationFlagged(flagsGSSAPI) {
		// Copied rather than appended in place: flagsGSSAPI belongs to the caller and may have spare capacity.
		flagsGSSAPI = append(append([]int(nil), flagsGSSAPI...), gssapi.ContextFlagDeleg)
	}

	if opt.mutual || mutualFlagged(flagsGSSAPI) || mutualRequired(optionsAP) {
		// Copied for the same reason as above: both slices belong to the caller.
		if !mutualFlagged(flagsGSSAPI) {
			flagsGSSAPI = append(append([]int(nil), flagsGSSAPI...), gssapi.ContextFlagMutual)
		}

		if !mutualRequired(optionsAP) {
			optionsAP = append(append([]int(nil), optionsAP...), flags.APOptionMutualRequired)
		}
	}

	cname, crealm := cl.Principal()

	if imp := opt.onBehalfOf; imp != nil {
		if delegationFlagged(flagsGSSAPI) {
			return m, errors.New("a ticket obtained on behalf of another principal cannot carry a delegated credential: only a principal holding its own TGT can forward it")
		}

		crealm, cname = imp.CRealm, imp.CName
	}

	auth, err := krb5TokenAuthenticator(cl, crealm, cname, tkt, sessionKey, flagsGSSAPI, opt.channelBinding)
	if err != nil {
		return m, err
	}

	APReq, err := messages.NewAPReq(
		tkt,
		sessionKey,
		auth,
	)
	if err != nil {
		return m, err
	}

	for _, o := range optionsAP {
		types.SetFlag(&APReq.APOptions, o)
	}

	m.APReq = APReq
	m.key = sessionKey

	return m, nil
}

// newAuthenticatorChksum creates the authenticator checksum for a kerberos MechToken as described by RFC 4121
// Section 4.1.1.
//
// A nil channel binding leaves Bnd as the sixteen zero bytes that mean no channel bindings. A nil deleg produces
// the 24 octet checksum that carries no delegated credential.
//
// Requesting gssapi.ContextFlagDeleg without supplying deleg returns gssapi.ErrDelegationMissing: RFC 4121 Section
// 4.1.1 makes the delegation fields present if and only if the flag is set, and a checksum claiming a delegation
// it does not carry is rejected by MIT with GSS_S_FAILURE on reading DlgOpt as 0.
func newAuthenticatorChksum(flags []int, cb *gssapi.ChannelBinding, deleg []byte) ([]byte, error) {
	c := gssapi.AuthenticatorChecksum{
		Bnd:   cb.Bnd(),
		Deleg: deleg,
	}

	for _, i := range flags {
		c.Flags |= uint32(i) //nolint:gosec // G115: the GSS-API context flags are small positive constants.
	}

	return c.Marshal()
}

// krb5TokenAuthenticator creates a new kerberos authenticator for kerberos MechToken.
//
// When gssapi.ContextFlagDeleg is requested a forwarded TGT is obtained from the KDC and carried in the checksum as
// a KRB_CRED, encrypted under the session key of the ticket authenticating the context. RFC 4121 Section 4.1.1
// requires that key specifically: "The EncryptedData field of the KRB_CRED message MUST be encrypted in the session
// key of the ticket used to authenticate the context."
//
// crealm and cname name the client the ticket was issued to: the client itself, or the principal it obtained the
// ticket on behalf of.
func krb5TokenAuthenticator(cl *client.Client, crealm string, cname types.PrincipalName, tkt messages.Ticket, sessionKey types.EncryptionKey, flags []int, cb *gssapi.ChannelBinding) (types.Authenticator, error) {
	// RFC 4121 Section 4.1.1.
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

	auth.Cksum = types.Checksum{
		CksumType: chksumtype.GSSAPI,
		Checksum:  chksum,
	}

	// MS-KILE Section 3.2.5.2 has a client that supplies channel bindings also advertise KERB_AP_OPTIONS_CBT in
	// the authenticator's authorization data, which is how a Windows acceptor with ApplicationRequiresCBT tells a
	// binding-capable client from one predating the feature. The Bnd field alone does not carry that: an unbound
	// request and a request from a client that cannot bind at all look identical there.
	if cb != nil {
		if auth.AuthorizationData, err = types.ADAPOptions(types.ADAPOptionsCBT).AuthorizationData(); err != nil {
			return auth, krberror.Errorf(err, krberror.EncodingError, "error generating authenticator authorization data")
		}
	}

	return auth, nil
}

// delegationRequested reports whether any of the flags carries GSS_C_DELEG_FLAG. The bit is tested rather than the
// value because callers may combine flags into a single slice element.
func delegationRequested(cl *client.Client, tkt messages.Ticket, flags []int) bool {
	deleg, policy := delegationFlags(flags)

	// ContextFlagDelegPolicy asks that the KDC's opinion be honoured, so wherever it appears the ticket decides.
	// MIT differs here: because its flag mask sets GSS_C_DELEG_FLAG unconditionally, a caller passing both flags
	// delegates whether or not the ticket permits it, and only its enforce_ok_as_delegate configuration, which
	// replaces one flag with the other, produces the gate. A caller that names the policy flag at all has asked
	// for the gate, so honouring it is the reading that cannot surprise anyone into over-delegating.
	if policy {
		// ASVS v5.0.0-13.2.2: With this flag the identity is only delegated to services that the KDC trusts with it.
		return cl.OKAsDelegate(tkt.SName)
	}

	// DEFAULT MISS ASVS v5.0.0-13.2.2: Without the policy flag, a service that the KDC doesn't mark as trusted gets the
	// identity as well when delegation is asked for.
	return deleg
}

// delegationFlagged reports whether any delegation is being asked for, ignoring whether policy would permit it.
// It exists to keep the option plumbing from adding a flag the caller already supplied.
func delegationFlagged(flags []int) bool {
	deleg, policy := delegationFlags(flags)

	return deleg || policy
}

// mutualFlagged reports whether GSS_C_MUTUAL_FLAG appears. The bit is tested rather than the value, because callers
// may combine flags into a single slice element.
func mutualFlagged(contextFlags []int) bool {
	for _, i := range contextFlags {
		if i&gssapi.ContextFlagMutual != 0 {
			return true
		}
	}

	return false
}

// mutualRequired reports whether the MUTUAL-REQUIRED AP option appears. AP options are bit positions, not masks, so
// the values are compared.
func mutualRequired(optionsAP []int) bool {
	return slices.Contains(optionsAP, flags.APOptionMutualRequired)
}

// delegationFlags reports which delegation flags appear. The bits are tested rather than the values, because
// callers may combine flags into a single slice element.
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

// delegatedCredential obtains a forwarded TGT and marshals it as the KRB_CRED that RFC 4121 Section 4.1.1 carries
// in the Deleg field of the authenticator checksum.
//
// Unlike MIT, which silently clears GSS_C_DELEG_FLAG when forwarding fails, a failure here is returned. This
// library has no ret_flags plumbing, so a caller could not observe the downgrade and would believe a delegation had
// happened that had not.
//
// Failures are wrapped with fmt.Errorf and %w rather than with krberror.Errorf. krberror.Krberror flattens what it
// wraps into strings and exposes no Unwrap, which would break the chain and leave a caller unable to tell
// client.ErrNotForwardable; the one failure with an operator-actionable remedy, from any other KDC error except by
// matching on substrings.
func delegatedCredential(cl *client.Client, tkt messages.Ticket, sessionKey types.EncryptionKey) ([]byte, error) {
	ftgt, dep, err := cl.ForwardedTGT(tkt.SName, sessionKey)
	if err != nil {
		return nil, fmt.Errorf("error obtaining a forwarded TGT to delegate: %w", err)
	}

	cname, crealm := cl.Principal()
	info := messages.NewKrbCredInfo(dep, cname, crealm)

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

// isKerberosMech reports whether the object identifier names a Kerberos 5 GSS-API mechanism this library speaks.
func isKerberosMech(oid asn1.ObjectIdentifier) bool {
	return oid.Equal(gssapi.OIDKRB5.OID()) || oid.Equal(gssapi.OIDMSLegacyKRB5.OID())
}

// kerberosMechIndex returns the position of the first Kerberos mechanism in the list, or -1 when it holds none.
//
// The position matters and not only the presence. RFC 4178 Section 4.2.1 lists mechTypes "in decreasing preference
// order", so position zero is both the mechanism the optimistic mechToken belongs to and the initiator's first
// choice, which is what Section 5 weighs when deciding whether a mechListMIC exchange is required.
func kerberosMechIndex(mechTypes []asn1.ObjectIdentifier) int {
	for i, m := range mechTypes {
		if isKerberosMech(m) {
			return i
		}
	}

	return -1
}

// apRepSequenceNumber returns the acceptor's initial sequence number for the AP-REP that answers this token. It is
// chosen at random, https://www.rfc-editor.org/rfc/rfc4120#section-3.2.4, once per token, so the AP-REP and the
// acceptor's mechListMIC agree however often either is built.
func (m *KRB5Token) apRepSequenceNumber() (int64, error) {
	if m.apRepSeqNumSet {
		return m.apRepSeqNum, nil
	}

	// ASVS v5.0.0-11.3.4: The sequence number is from a CSPRNG, so contexts with the same key don't start from the same
	// one.
	n, err := rand.Int(rand.Reader, big.NewInt(math.MaxUint32))
	if err != nil {
		return 0, fmt.Errorf("spnego: generate the acceptor sequence number: %w", err)
	}

	// Kept to 30 bits as for the authenticator, for peers that encode sequence numbers as signed.
	m.apRepSeqNum, m.apRepSeqNumSet = n.Int64()&0x3fffffff, true

	return m.apRepSeqNum, nil
}

// acceptorSequenceNumber returns the sequence number of the acceptor's first per-message token on the context this
// token establishes: the one in the AP-REP where mutual authentication was requested,
// https://www.rfc-editor.org/rfc/rfc4120#section-5.5.2, and otherwise the initiator's own, as MIT krb5 and Windows
// use where the acceptor sends no AP-REP.
func (m *KRB5Token) acceptorSequenceNumber() (int64, error) {
	if mutualRequested(m) {
		return m.apRepSequenceNumber()
	}

	return m.APReq.Authenticator.SeqNumber, nil
}

// assertedSubkey returns the subkey the acceptor asserts in its AP-REP, or the zero key when it asserts none. It is
// generated once per token, so the AP-REP and the acceptor's mechListMIC agree however often either is built.
func (m *KRB5Token) assertedSubkey() (types.EncryptionKey, error) {
	if len(m.acceptorSubkey.KeyValue) > 0 {
		return m.acceptorSubkey, nil
	}

	// Asserting a subkey is optional, https://www.rfc-editor.org/rfc/rfc4121#section-2, and is done only when the
	// service is configured to and the AP-REQ asks for the AP-REP that carries it.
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
	if !acceptorSubkeyEType(base.KeyType) {
		return types.EncryptionKey{}, nil
	}

	e, err := crypto.GetEType(base.KeyType)
	if err != nil {
		return types.EncryptionKey{}, fmt.Errorf("spnego: generate the acceptor subkey: %w", err)
	}

	seed := make([]byte, e.GetKeySeedBitLength()/8)
	// ASVS v5.0.0-11.5.1, v5.0.0-11.6.1: The key is from a CSPRNG and has the full length of its type.
	if _, err = rand.Read(seed); err != nil {
		return types.EncryptionKey{}, fmt.Errorf("spnego: generate the acceptor subkey: %w", err)
	}

	m.acceptorSubkey = types.EncryptionKey{KeyType: base.KeyType, KeyValue: e.RandomToKey(seed)}

	return m.acceptorSubkey, nil
}

func acceptorSubkeyEType(id int32) bool {
	switch id {
	case etypeID.AES128_CTS_HMAC_SHA1_96, etypeID.AES256_CTS_HMAC_SHA1_96,
		etypeID.AES128_CTS_HMAC_SHA256_128, etypeID.AES256_CTS_HMAC_SHA384_192:
		return true
	default:
		return false
	}
}
