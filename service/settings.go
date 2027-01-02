// SPDX-FileCopyrightText: 2019 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"log"
	"net/http"
	"time"

	"github.com/go-krb5/krb5/gssapi"
	"github.com/go-krb5/krb5/keytab"
	"github.com/go-krb5/krb5/types"
)

// Settings defines service side configuration settings.
type Settings struct {
	Keytab                *keytab.Keytab
	ktprinc               *types.PrincipalName
	sname                 string
	requireHostAddr       bool
	disablePACDecoding    bool
	cAddr                 types.HostAddress
	maxClockSkew          time.Duration
	logger                *log.Logger
	sessionMgr            SessionMgr
	unauthorizedHandler   http.Handler
	channelBinding        *gssapi.ChannelBinding
	channelBindingSupport bool

	acceptMissingGSSAPIChecksum               bool
	acceptUnframedAPReq                       bool
	answerWithoutMutualRequest                bool
	acceptPACWithoutLogonInfo                 bool
	ignoreTicketAddressesWithoutClientAddress bool
	ignoreNetBIOSTicketAddresses              bool
	acceptDistinctAuthenticatorsWithSameTime  bool
	assertAcceptorSubkey                      bool
	permittedTransitedRealms                  []string
	acceptUncheckedTransitedRealms            bool
	acceptUnknownAuthorizationData            bool
	refuseAnonymous                           bool
}

// NewSettings creates a new service Settings.
func NewSettings(kt *keytab.Keytab, settings ...func(*Settings)) *Settings {
	s := new(Settings)

	s.Keytab = kt
	for _, set := range settings {
		set(s)
	}

	return s
}

// RequireHostAddr used to configure service side to required host addresses to be specified in Kerberos tickets.
//
// s := NewSettings(kt, RequireHostAddr(true)).
//
// ASVS v5.0.0-8.2.4 (L3 / PARTIAL): tickets without addresses are accepted unless this is set.
func RequireHostAddr(b bool) func(*Settings) {
	return func(s *Settings) {
		s.requireHostAddr = b
	}
}

// RequireHostAddr indicates if the service should require the host address to be included in the ticket.
func (s *Settings) RequireHostAddr() bool {
	return s.requireHostAddr
}

// DecodePAC used to configure service side to enable/disable PAC decoding if the PAC is present.
// Defaults to enabled if not specified.
//
// s := NewSettings(kt, DecodePAC(false)).
//
// ASVS v5.0.0-6.8.2 (L2 / PARTIAL): with false, the PAC isn't verified. Nothing in it is used either, so the
// credentials have no groups.
func DecodePAC(b bool) func(*Settings) {
	return func(s *Settings) {
		s.disablePACDecoding = !b
	}
}

// DecodePAC indicates whether the service should decode any PAC information present in the ticket.
func (s *Settings) DecodePAC() bool {
	return !s.disablePACDecoding
}

// AcceptPACWithoutLogonInfo configures the service to accept a PAC that carries no logon information
// (KERB_VALIDATION_INFO) buffer. It is false unless set, and a ticket with such a PAC is then refused while PAC
// decoding is enabled.
//
// This is an interoperability option, not part of the specification. MS-PAC Section 2.4 requires the buffer: "PAC
// structures MUST contain one buffer of this type", https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/3341cfa2-6ef5-42e0-b7bc-4544884bf399
//
// MIT krb5 KDCs from release 1.20 put a PAC with no logon information in every ticket, so a service that decodes PACs
// refuses every ticket from such a realm unless this is set, or PAC decoding is disabled with DecodePAC. The
// credentials of a ticket accepted this way carry no ADCredentials from the logon information.
//
// s := NewSettings(kt, AcceptPACWithoutLogonInfo(true)).
//
// ASVS v5.0.0-2.2.1 (L1 / PARTIAL): with this option, a PAC that isn't complete is accepted, and the credentials have
// no groups.
func AcceptPACWithoutLogonInfo(b bool) func(*Settings) {
	return func(s *Settings) {
		s.acceptPACWithoutLogonInfo = b
	}
}

// AcceptPACWithoutLogonInfo indicates whether the service accepts a PAC that carries no logon information buffer.
func (s *Settings) AcceptPACWithoutLogonInfo() bool {
	return s.acceptPACWithoutLogonInfo
}

// AcceptMissingGSSAPIChecksum configures the service to accept a GSS-API token whose authenticator doesn't carry the
// checksum of the mechanism. It is false unless set, and such a token is then refused with KRB_AP_ERR_INAPP_CKSUM.
//
// This is an interoperability option, not part of the specification. RFC 4121 Section 4.1.1 says "the authenticator in the
// KRB_AP_REQ message MUST include the optional sequence number and the checksum field" and "the checksum type MUST be
// 0x8003", https://www.rfc-editor.org/rfc/rfc4121#section-4.1.1
//
// Apache Kerby sends neither, and some SMB clients send no checksum, or that of another type as older versions of Samba do.
// MIT krb5 and Windows accept them. The checksum is what carries the channel binding, the flags and a delegated credential of
// the client, so a client accepted this way has none of them. RequireChannelBinding and RequireChannelBindingSupport still
// refuse it.
//
// s := NewSettings(kt, AcceptMissingGSSAPIChecksum(true)).
//
// ASVS v5.0.0-2.2.1 (L1 / PARTIAL): with this option, a token without the checksum is accepted, and what the client
// asked for in it is unknown.
func AcceptMissingGSSAPIChecksum(b bool) func(*Settings) {
	return func(s *Settings) {
		s.acceptMissingGSSAPIChecksum = b
	}
}

// AcceptMissingGSSAPIChecksum indicates whether the service accepts a GSS-API token without the checksum of the mechanism.
func (s *Settings) AcceptMissingGSSAPIChecksum() bool {
	return s.acceptMissingGSSAPIChecksum
}

// AcceptUnframedAPReq configures the service to accept an AP-REQ on its own in a NegTokenInit of SPNEGO, without the
// framing of the GSS-API. It is false unless set, and such a token is then refused.
//
// This is an interoperability option, not part of the specification. RFC 4121 Section 4.1 says that "all context
// establishment tokens emitted by the Kerberos Version 5 GSS-API mechanism SHALL have the framing",
// https://www.rfc-editor.org/rfc/rfc4121#section-4.1
//
// The LDAP client of Impacket sends it in this form. It is verified like any other, and the reply has the framing.
//
// s := NewSettings(kt, AcceptUnframedAPReq(true)).
//
// ASVS v5.0.0-2.2.1 (L1 / PARTIAL): with this option, a token without the framing is accepted, but verified like any
// other.
func AcceptUnframedAPReq(b bool) func(*Settings) {
	return func(s *Settings) {
		s.acceptUnframedAPReq = b
	}
}

// AcceptUnframedAPReq indicates whether the service accepts an AP-REQ without the framing of the GSS-API.
func (s *Settings) AcceptUnframedAPReq() bool {
	return s.acceptUnframedAPReq
}

// AnswerWithoutMutualRequest configures the service to answer every AP-REQ with an AP-REP. It is false unless set, and
// only a client that asks for mutual authentication then gets one.
//
// This is an interoperability option, not part of the specification. RFC 4120 Section 3.2.4 says that if mutual
// authentication is being performed "the KRB_AP_REQ message will have MUTUAL-REQUIRED set in its ap-options field, and a
// KRB_AP_REP message is required in response", https://www.rfc-editor.org/rfc/rfc4120#section-3.2.4
//
// Apache Kerby waits for an AP-REP without having set that option or the flag of the GSS-API. A client that doesn't expect
// an AP-REP can fail when it gets one, so set this only where all of the clients need it.
//
// s := NewSettings(kt, AnswerWithoutMutualRequest(true)).
func AnswerWithoutMutualRequest(b bool) func(*Settings) {
	return func(s *Settings) {
		s.answerWithoutMutualRequest = b
	}
}

// AnswerWithoutMutualRequest indicates whether the service answers an AP-REQ that doesn't ask for mutual authentication
// with an AP-REP.
func (s *Settings) AnswerWithoutMutualRequest() bool {
	return s.answerWithoutMutualRequest
}

// IgnoreTicketAddressesWithoutClientAddress configures the service to skip the check of a ticket's addresses when no
// client address has been set with ClientAddress. It is false unless set, and a ticket that carries addresses is then
// refused with KRB_AP_ERR_BADADDR when the client's address is not known.
//
// This is an interoperability option, not part of the specification. RFC 4120 Section 3.2.3 has the addresses in the
// ticket "searched for an address matching the operating-system reported address of the client" and the
// KRB_AP_ERR_BADADDR error returned if "no match is found", https://www.rfc-editor.org/rfc/rfc4120#section-3.2.3
//
// MIT krb5 compares the addresses only when the application has given it the client's address, so it accepts such
// tickets from a client whose address it does not know.
//
// s := NewSettings(kt, IgnoreTicketAddressesWithoutClientAddress(true)).
//
// ASVS v5.0.0-8.2.4 (L3 / PARTIAL): with this option, the addresses in a ticket aren't enforced when that of the client
// is unknown.
func IgnoreTicketAddressesWithoutClientAddress(b bool) func(*Settings) {
	return func(s *Settings) {
		s.ignoreTicketAddressesWithoutClientAddress = b
	}
}

// IgnoreTicketAddressesWithoutClientAddress indicates whether the service skips the check of a ticket's addresses
// when the client's address is not known.
func (s *Settings) IgnoreTicketAddressesWithoutClientAddress() bool {
	return s.ignoreTicketAddressesWithoutClientAddress
}

// IgnoreNetBIOSTicketAddresses configures the service not to count the NetBIOS addresses of a ticket, so that one with
// no others is accepted from any address, unless RequireHostAddr is set. The others are still checked. It is false
// unless set, and such a ticket is then refused with KRB_AP_ERR_BADADDR, as the address of a connection is never a
// NetBIOS one.
//
// This is an interoperability option, not part of the specification. RFC 4120 Section 3.2.3 has the addresses in the
// ticket "searched for an address matching the operating-system reported address of the client" and the
// KRB_AP_ERR_BADADDR error returned if "no match is found", https://www.rfc-editor.org/rfc/rfc4120#section-3.2.3
//
// Clients such as sspi-rs ask for tickets with the name of their computer as the only address, which the KDC of MIT krb5
// puts in them.
//
// s := NewSettings(kt, IgnoreNetBIOSTicketAddresses(true)).
//
// ASVS v5.0.0-8.2.4 (L3 / PARTIAL): with this option, a ticket that only has NetBIOS addresses works from any address.
func IgnoreNetBIOSTicketAddresses(b bool) func(*Settings) {
	return func(s *Settings) {
		s.ignoreNetBIOSTicketAddresses = b
	}
}

// IgnoreNetBIOSTicketAddresses indicates whether the service doesn't count the NetBIOS addresses of a ticket.
func (s *Settings) IgnoreNetBIOSTicketAddresses() bool {
	return s.ignoreNetBIOSTicketAddresses
}

// PermitTransitedRealms configures realms that a client may have been authenticated through, in addition to those on the
// hierarchical path between its realm and that of the service. Between CS.EXAMPLE.COM and EE.EXAMPLE.COM that path is
// EXAMPLE.COM.
//
// RFC 4120 Section 2.7: "Application servers MUST either do the transited-realm checks themselves or reject cross-realm
// tickets without TRANSITED-POLICY-CHECKED set", https://www.rfc-editor.org/rfc/rfc4120#section-2.7. The realms are
// checked for tickets without that flag, and a ticket that went through another realm is refused with
// KRB_AP_PATH_NOT_ACCEPTED. Realms that share a key directly have none between them, and need no setting.
//
// s := NewSettings(kt, PermitTransitedRealms("HUB.EXAMPLE.ORG")).
//
// ASVS v5.0.0-6.8.1 (L2 / FULL): only the realms listed here and those on the hierarchical path can vouch for users of
// others.
func PermitTransitedRealms(realms ...string) func(*Settings) {
	return func(s *Settings) {
		s.permittedTransitedRealms = append(s.permittedTransitedRealms, realms...)
	}
}

// PermittedTransitedRealms returns the realms that a client may have been authenticated through, in addition to those
// on the hierarchical path between its realm and that of the service.
func (s *Settings) PermittedTransitedRealms() []string {
	return s.permittedTransitedRealms
}

// AcceptUncheckedTransitedRealms configures the service to accept tickets whatever realms the client was authenticated
// through, even though neither the KDC nor this library checked them. It is false unless set. Prefer
// PermitTransitedRealms, which names the realms to trust.
//
// This is an interoperability option, not part of the specification, which requires the check in RFC 4120 Section 2.7:
// https://www.rfc-editor.org/rfc/rfc4120#section-2.7
//
// WARNING: every KDC on the way can claim to have authenticated any principal of the realms behind it. With this set, a
// realm that is trusted for its own principals only can impersonate those of others.
//
// s := NewSettings(kt, AcceptUncheckedTransitedRealms(true)).
//
// ASVS v5.0.0-6.8.1 (L2 / PARTIAL): with this option, every realm on the way can impersonate users of others.
func AcceptUncheckedTransitedRealms(b bool) func(*Settings) {
	return func(s *Settings) {
		s.acceptUncheckedTransitedRealms = b
	}
}

// AcceptUncheckedTransitedRealms indicates whether the service accepts tickets whatever realms the client was
// authenticated through.
func (s *Settings) AcceptUncheckedTransitedRealms() bool {
	return s.acceptUncheckedTransitedRealms
}

// RefuseAnonymous configures the service to refuse anonymous clients with KDC_ERR_POLICY. It is false unless set, and every
// anonymous client is then accepted with the name WELLKNOWN/ANONYMOUS, for which [types.PrincipalName.IsAnonymous] is true.
//
// Anyone who can reach the KDC can be such a client if it allows anonymous PKINIT. Set this for a service that lets in whoever
// has a ticket, or that has to record who its clients are: https://www.rfc-editor.org/rfc/rfc8062#section-8
//
// s := NewSettings(kt, RefuseAnonymous(true)).
//
// RFC8062 §8 (MAY / FULL): anonymous clients are refused with this option.
func RefuseAnonymous(b bool) func(*Settings) {
	return func(s *Settings) {
		s.refuseAnonymous = b
	}
}

// RefuseAnonymous indicates whether the service refuses anonymous clients.
func (s *Settings) RefuseAnonymous() bool {
	return s.refuseAnonymous
}

// AcceptUnknownAuthorizationData configures the service to accept a ticket or authenticator with authorization data that
// this library doesn't know, even though it isn't marked as optional. It is false unless set, and such an AP-REQ is then
// refused with KRB_ERR_GENERIC.
//
// This is an interoperability option, not part of the specification. RFC 4120 Section 5.2.6 says that if an unknown type
// is received "then, unless it is encapsulated in a known authorization data element amending the criticality of the
// elements it contains, authentication MUST fail", https://www.rfc-editor.org/rfc/rfc4120#section-5.2.6
//
// Windows ignores such data, as MS-KILE Section 3.1.5.5 describes. It can restrict what a ticket may be used for, such as
// one that is only meant for the armor of FAST, and a service with this option doesn't notice.
//
// s := NewSettings(kt, AcceptUnknownAuthorizationData(true)).
//
// ASVS v5.0.0-2.2.1 (L1 / PARTIAL): with this option, a ticket is accepted without knowing what it is restricted to.
func AcceptUnknownAuthorizationData(b bool) func(*Settings) {
	return func(s *Settings) {
		s.acceptUnknownAuthorizationData = b
	}
}

// AcceptUnknownAuthorizationData indicates whether the service accepts authorization data that this library doesn't know
// and that isn't marked as optional.
func (s *Settings) AcceptUnknownAuthorizationData() bool {
	return s.acceptUnknownAuthorizationData
}

// AcceptDistinctAuthenticatorsWithSameTime configures the service to tell authenticators that carry the same time apart
// by a hash of their ciphertext when it checks for replays. It is false unless set, and the second of two authenticators
// from one client to one service with the same time, to the microsecond, is then refused with KRB_AP_ERR_REPEAT even
// though it is not a copy of the first.
//
// This is an interoperability option, not part of the specification. RFC 4120 Section 3.2.3 has the replay cache hold
// "at least the server name, along with the client name, time, and microsecond fields from the recently-seen
// authenticators, and if a matching tuple is found, the KRB_AP_ERR_REPEAT error is returned",
// https://www.rfc-editor.org/rfc/rfc4120#section-3.2.3
//
// MIT krb5 from release 1.18 identifies an authenticator by its ciphertext instead. The same section has clients ensure
// that timestamps are not reused, but a client can only do that within one process, so a principal used by several
// processes or hosts at once is occasionally refused unless this is set. An authenticator is encrypted with a random
// confounder and its integrity is verified before the check, so a copy of one already presented is still refused.
//
// s := NewSettings(kt, AcceptDistinctAuthenticatorsWithSameTime(true)).
func AcceptDistinctAuthenticatorsWithSameTime(b bool) func(*Settings) {
	return func(s *Settings) {
		s.acceptDistinctAuthenticatorsWithSameTime = b
	}
}

// AcceptDistinctAuthenticatorsWithSameTime indicates whether the service tells authenticators that carry the same time
// apart by a hash of their ciphertext when it checks for replays.
func (s *Settings) AcceptDistinctAuthenticatorsWithSameTime() bool {
	return s.acceptDistinctAuthenticatorsWithSameTime
}

// AssertAcceptorSubkey configures the service to assert a subkey of its own in the AP-REP it returns when the AP-REQ
// asks for mutual authentication. It is false unless set, and the AP-REP then carries no subkey.
//
// Both behaviors meet the specification. RFC 4121 Section 2 says "the acceptor MAY assert a subkey in the AP-REP
// message. If the acceptor asserts a subkey, the base key is the acceptor-asserted subkey and subsequent per-message
// tokens MUST be flagged with "AcceptorSubkey"", https://www.rfc-editor.org/rfc/rfc4121#section-2, and RFC 4120
// Section 3.2.4 says "A subkey MAY be included if the server desires to negotiate a different subkey",
// https://www.rfc-editor.org/rfc/rfc4120#section-3.2.4
//
// MIT krb5 and Windows assert one whenever mutual authentication is requested. The subkey is a random key of the
// encryption type of the initiator's subkey, or of the ticket session key when the initiator sent none, and is only
// asserted for the AES encryption types, which RFC 4121 Section 1 counts as newer encryption types,
// https://www.rfc-editor.org/rfc/rfc4121#section-1, as MIT krb5 asserts none for triple DES or RC4-HMAC. The
// mechListMIC the service returns is then protected with the subkey. This library offers no per-message protection
// on the acceptor's side of a context, so the subkey serves only that mechListMIC and the initiator's later tokens,
// and the reply carrying the AP-REP must reach the initiator for it to learn the key.
//
// s := NewSettings(kt, AssertAcceptorSubkey(true)).
//
// ASVS v5.0.0-11.3.4 (L3 / PARTIAL): the key is only new for each context with this option, or if the client sends a
// subkey. Otherwise all contexts of a ticket count their messages with the same key.
func AssertAcceptorSubkey(b bool) func(*Settings) {
	return func(s *Settings) {
		s.assertAcceptorSubkey = b
	}
}

// AssertAcceptorSubkey indicates whether the service asserts a subkey in the AP-REP it returns.
func (s *Settings) AssertAcceptorSubkey() bool {
	return s.assertAcceptorSubkey
}

// ClientAddress used to configure service side with the clients host address to be used during validation.
//
// s := NewSettings(kt, ClientAddress(h)).
func ClientAddress(h types.HostAddress) func(*Settings) {
	return func(s *Settings) {
		s.cAddr = h
	}
}

// ClientAddress returns the client host address which has been provided to the service.
func (s *Settings) ClientAddress() types.HostAddress {
	return s.cAddr
}

// Logger used to configure service side with a logger.
//
// s := NewSettings(kt, Logger(l)).
//
// ASVS v5.0.0-16.2.3 (L2 / SCOPE): give it a logger that only writes to the places in your inventory.
// ASVS v5.0.0-16.2.4 (L2 / NONE): the entries are free text rather than of a common format.
// ASVS v5.0.0-16.4.1 (L2 / NONE): names from the client are written as they are.
// ASVS v5.0.0-16.3.1 (L2 / PARTIAL): nothing is logged without this option. With it the SPNEGO handler logs who was
// authenticated or refused, but VerifyAPREQ only returns that.
// ASVS v5.0.0-16.3.3 (L2 / PARTIAL): an attempt such as a replay is only logged as the reason why the SPNEGO handler
// refused it.
// ASVS v5.0.0-16.3.4 (L2 / PARTIAL): with this option, parts of a PAC that can't be decoded and errors of the SPNEGO
// handler are logged.
func Logger(l *log.Logger) func(*Settings) {
	return func(s *Settings) {
		s.logger = l
	}
}

// Logger returns the logger instances configured for the service. If none is configured nill will be returned.
func (s *Settings) Logger() *log.Logger {
	return s.logger
}

// KeytabPrincipal used to override the principal name used to find the key in the keytab.
//
// s := NewSettings(kt, KeytabPrincipal("someaccount")).
//
// MS-KILE §3.4.5 (INFO / PARTIAL): a ticket for RestrictedKrbHost is not treated in a special way. It is accepted when
// this names the account of the computer, or the keytab has the name.
func KeytabPrincipal(p string) func(*Settings) {
	return func(s *Settings) {
		// ASVS v5.0.0-9.1.3 (L1 / FULL): the configuration of the service chooses the key, and not the name in the
		// ticket.
		pn, _ := types.ParseSPNString(p)
		s.ktprinc = &pn
	}
}

// KeytabPrincipal returns the principal name used to find the key in the keytab if it has been overridden.
func (s *Settings) KeytabPrincipal() *types.PrincipalName {
	return s.ktprinc
}

// MaxClockSkew used to configure service side with the maximum acceptable clock skew
// between the service and the issue time of kerberos tickets
//
// s := NewSettings(kt, MaxClockSkew(d)).
func MaxClockSkew(d time.Duration) func(*Settings) {
	return func(s *Settings) {
		s.maxClockSkew = d
	}
}

// MaxClockSkew returns the maximum acceptable clock skew between the service and the issue time of kerberos tickets.
// If none is defined a duration of 5 minutes is returned.
func (s *Settings) MaxClockSkew() time.Duration {
	if s.maxClockSkew.Nanoseconds() == 0 {
		// ASVS v5.0.0-9.2.1 (L1 / FULL): the clock skew is limited to 5 minutes unless another value is set.
		return time.Duration(5) * time.Minute
	}

	return s.maxClockSkew
}

// SName used provide a specific service name to the service settings.
//
// s := NewSettings(kt, SName("HTTP/some.service.com")).
func SName(sname string) func(*Settings) {
	return func(s *Settings) {
		s.sname = sname
	}
}

// SName returns the specific service name to the service.
func (s *Settings) SName() string {
	return s.sname
}

// SessionManager configures a session manager to establish sessions with clients to avoid excessive authentication challenges.
//
// s := NewSettings(kt, SessionManager(sm)).
//
// ASVS v5.0.0-7.2.1 (L1 / SCOPE): the session manager has to verify the tokens of sessions.
func SessionManager(sm SessionMgr) func(*Settings) {
	return func(s *Settings) {
		s.sessionMgr = sm
	}
}

// SessionManager returns any configured session manager.
func (s *Settings) SessionManager() SessionMgr {
	return s.sessionMgr
}

// UnauthorizedHandler configures a handler that is called in place of the default 401 response whenever
// SPNEGOKRB5Authenticate does not authenticate a request. This includes a request with no Authorization header, one
// whose token is malformed or fails validation, and one that needs a further negotiation leg.
//
// The WWW-Authenticate header is already set on the response when the handler is called, and the handler writes the
// status code and the body itself. It should normally write 401 so that a client can still negotiate. The handler
// that SPNEGOKRB5Authenticate wraps is not called.
//
// s := NewSettings(kt, UnauthorizedHandler(h)).
func UnauthorizedHandler(h http.Handler) func(*Settings) {
	return func(s *Settings) {
		s.unauthorizedHandler = h
	}
}

// UnauthorizedHandler returns any configured handler for requests that are not authenticated.
func (s *Settings) UnauthorizedHandler() http.Handler {
	return s.unauthorizedHandler
}

// RequireChannelBinding used to configure the service to require the GSS-API channel binding provided. The binding
// is compared against the Bnd field of the AP_REQ authenticator checksum described by RFC 4121 Section 4.1.1.
//
// When configured, a request that carries no channel binding is rejected: requiring a binding means requiring it.
// When left unset no verification is performed, which is the default.
//
// Passing a nil binding disables verification exactly as if this option were never supplied: there is no error and
// no log line, the service simply accepts requests without checking a binding. The gssapi.NewChannelBinding*
// constructors return a nil binding alongside a non-nil error in some cases (for example, no mTLS on the
// connection, or a certificate whose signature algorithm such as Ed25519 has no single hash to bind to), so callers
// must check that error rather than discarding it before passing the result here.
//
// s := NewSettings(kt, RequireChannelBinding(cb)).
//
// ASVS v5.0.0-12.3.5 (L3 / PARTIAL): without this option, authentication isn't bound to the TLS connection and can be
// relayed over another one.
// ASVS v5.0.0-16.5.3 (L2 / NONE): a nil binding, which the constructors return with an error, turns the check off
// without a warning.
func RequireChannelBinding(cb *gssapi.ChannelBinding) func(*Settings) {
	return func(s *Settings) {
		s.channelBinding = cb
	}
}

// RequireChannelBinding returns the channel binding the service requires, or nil if it does not require one.
func (s *Settings) RequireChannelBinding() *gssapi.ChannelBinding {
	return s.channelBinding
}

// RequireChannelBindingSupport applies the weaker rule MS-KILE Section 3.4.5.3 gives an application server whose
// ApplicationRequiresCBT parameter is set: reject a request whose channel binding is all zero AND which does not
// advertise KERB_AP_OPTIONS_CBT, and accept everything else.
//
// This is deliberately NOT what RequireChannelBinding does, and the two are not interchangeable.
// RequireChannelBinding demands that the binding match, so a stripped binding is refused. This setting only
// demands that the peer be capable of binding, so a client that advertises KERB_AP_OPTIONS_CBT and then sends no
// binding is accepted; which is the stripped-binding downgrade RequireChannelBinding exists to prevent. It is
// offered for parity with Windows deployments that must still admit such clients, and is the weaker of the two.
//
// Prefer RequireChannelBinding. Reach for this one only when a peer you cannot change forces it.
//
// If both are configured RequireChannelBinding is applied and this is ignored, since a binding that must match
// already satisfies a rule asking only that the peer could have bound.
//
//	s := NewSettings(kt, RequireChannelBindingSupport(true)).
//
// ASVS v5.0.0-12.3.5 (L3 / NONE): the binding is neither required nor compared, so relaying isn't prevented. Use
// RequireChannelBinding.
// MS-KILE §3.4.1 (INFO / FULL): this is the parameter ApplicationRequiresCBT.
func RequireChannelBindingSupport(b bool) func(*Settings) {
	return func(s *Settings) {
		s.channelBindingSupport = b
	}
}

// RequireChannelBindingSupport indicates whether the service requires peers to advertise channel binding support.
func (s *Settings) RequireChannelBindingSupport() bool {
	return s.channelBindingSupport
}

// SessionMgr must provide a ways to:
//
// - Create new sessions and in the process add a value to the session under the key provided.
//
// - Get an existing session returning the value in the session under the key provided.
// Return nil bytes and/or error if there is no session.
//
// ASVS v5.0.0-7.4.1 (L1 / SCOPE): there is no method to end a session, so do that in the session manager when a user
// logs out.
// ASVS v5.0.0-7.4.2 (L1 / SCOPE): end the sessions of a user whose account is disabled or deleted.
// ASVS v5.0.0-7.4.5 (L2 / SCOPE): let administrators end the sessions of one user or of all.
// ASVS v5.0.0-3.3.1 (L1 / SCOPE): set the Secure attribute on the cookie, and use the __Host- or __Secure- prefix.
// ASVS v5.0.0-3.3.2 (L2 / SCOPE): set the SameSite attribute of the cookie.
// ASVS v5.0.0-3.3.3 (L2 / SCOPE): use the __Host- prefix for the name of the cookie, unless other hosts need it.
// ASVS v5.0.0-3.3.4 (L2 / SCOPE): set the HttpOnly attribute of the cookie.
// ASVS v5.0.0-7.2.3 (L1 / SCOPE): give the tokens of sessions at least 128 random bits. Those of
// credentials.Credentials.SessionID have fewer.
// ASVS v5.0.0-7.3.1 (L2 / SCOPE): end a session that isn't used for some time.
// ASVS v5.0.0-7.2.2 (L1 / SCOPE): make a new token for each call of New.
type SessionMgr interface {
	New(w http.ResponseWriter, r *http.Request, k any, v []byte) error
	Get(r *http.Request, k any) ([]byte, error)
}
