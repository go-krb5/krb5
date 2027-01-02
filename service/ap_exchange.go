// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"crypto/hmac"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/go-krb5/krb5/credentials"
	"github.com/go-krb5/krb5/gssapi"
	"github.com/go-krb5/krb5/iana/addrtype"
	"github.com/go-krb5/krb5/iana/chksumtype"
	"github.com/go-krb5/krb5/iana/errorcode"
	"github.com/go-krb5/krb5/iana/flags"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/pac"
	"github.com/go-krb5/krb5/types"
)

func ticketOptions(s *Settings) (opts []messages.VerifyOption) {
	if r := s.PermittedTransitedRealms(); len(r) > 0 {
		opts = append(opts, messages.PermitTransitedRealms(r...))
	}

	if s.AcceptUncheckedTransitedRealms() {
		// Interoperability, not RFC 4120 Section 2.7, which has the realms transited checked:
		// https://www.rfc-editor.org/rfc/rfc4120#section-2.7
		opts = append(opts, messages.AcceptUncheckedTransitedRealms())
	}

	if s.AcceptUnknownAuthorizationData() {
		// Interoperability, not RFC 4120 Section 5.2.6, which has such a ticket refused:
		// https://www.rfc-editor.org/rfc/rfc4120#section-5.2.6
		opts = append(opts, messages.AcceptUnknownAuthorizationData())
	}

	return opts
}

// VerifyAPREQ verifies an AP_REQ sent to the service. Returns a boolean for if the AP_REQ is valid and the client's principal name and realm.
//
// The credentials are returned only when the AP_REQ is valid. When it is not, they are nil, so that nothing marked
// authenticated is handed back together with an error.
//
// ASVS v5.0.0-7.2.1 (L1 / FULL): the ticket is verified by the service itself, with its own key.
// ASVS v5.0.0-16.5.3 (L2 / FULL): no credentials are returned with an error.
func VerifyAPREQ(apReq *messages.APReq, s *Settings) (bool, *credentials.Credentials, error) {
	var opts []messages.VerifyOption

	if s.IgnoreTicketAddressesWithoutClientAddress() {
		// Interoperability with MIT krb5, not RFC 4120 Section 3.2.3, which checks the ticket's addresses against the
		// client's: https://www.rfc-editor.org/rfc/rfc4120#section-3.2.3
		opts = append(opts, messages.IgnoreTicketAddressesWithoutClientAddress())
	}

	if s.IgnoreNetBIOSTicketAddresses() {
		// Interoperability with sspi-rs, not RFC 4120 Section 3.2.3 either.
		opts = append(opts, messages.IgnoreNetBIOSTicketAddresses())
	}

	opts = append(opts, ticketOptions(s)...)

	// ASVS v5.0.0-9.1.1 (L1 / FULL): the ticket has to decrypt with a key of this service, and the authenticator with
	// the key in the ticket.
	// ASVS v5.0.0-9.2.1 (L1 / FULL): the ticket has to be valid now, within the clock skew.
	ok, err := apReq.Verify(s.Keytab, s.MaxClockSkew(), s.ClientAddress(), s.KeytabPrincipal(), opts...)
	if err != nil || !ok {
		return false, nil, err
	}

	if err = verifyPolicy(&apReq.Ticket, s); err != nil {
		return false, nil, err
	}

	// RFC4121 §4.1.1.2 (MAY / FULL): the bindings of the initiator are ignored if the service has none.
	// RFC4121 §7 (INFO / FULL): the bindings of the initiator are ignored if the service has none. The initiator isn't
	// told.
	if cb := s.RequireChannelBinding(); cb != nil {
		// ASVS v5.0.0-12.3.5 (L3 / PARTIAL): the client has to be at the other end of the same TLS connection, but only
		// with RequireChannelBinding.
		if err = verifyChannelBinding(apReq, cb); err != nil {
			return false, nil, err
		}
	} else if s.RequireChannelBindingSupport() {
		if err = verifyChannelBindingSupport(apReq); err != nil {
			return false, nil, err
		}
	}

	// Check for replay.
	sname, srealm := replayCacheService(&apReq.Ticket, s)

	// Telling authenticators with the same time apart is interoperability with MIT krb5 when allowed, not RFC 4120
	// Section 3.2.3, which compares only the names and the time: https://www.rfc-editor.org/rfc/rfc4120#section-3.2.3
	distinct := s.AcceptDistinctAuthenticatorsWithSameTime()

	rc := GetReplayCache(s.MaxClockSkew())
	// RFC4120 §3.2.2 (SHOULD / FULL): an authenticator that was presented before is refused.
	// RFC4120 §3.2.3 (INFO / FULL): a replay gives KRB_AP_ERR_REPEAT.
	// MS-KILE §3.1.1.1 (MUST / FULL): the replay cache is always used and cannot be turned off.
	if rc.isReplay(sname, srealm, apReq.Authenticator, newAuthenticatorHash(apReq.EncryptedAuthenticator), distinct) {
		return false, nil,
			messages.NewKRBError(apReq.Ticket.SName, apReq.Ticket.Realm, errorcode.KRB_AP_ERR_REPEAT, "replay detected")
	}

	// RFC8062 §5 (MUST / PARTIAL): a service accepts the anonymous principal of any realm, but a client cannot ask for
	// such a ticket.
	creds := credentials.NewFromPrincipalName(apReq.Ticket.DecryptedEncPart.CName, apReq.Ticket.DecryptedEncPart.CRealm)
	creds.SetAuthTime(time.Now().UTC())
	// ASVS v5.0.0-7.3.2 (L2 / PARTIAL): the identity expires with the ticket, but the application has to check Expired.
	creds.SetValidUntil(apReq.Ticket.DecryptedEncPart.EndTime)

	if err = extractDelegatedCredential(apReq, creds); err != nil {
		return false, nil, err
	}

	if err = setPACCredentials(&apReq.Ticket, creds, s); err != nil {
		return false, nil, err
	}

	// ASVS v5.0.0-2.3.1 (L1 / FULL): the client is only marked as authenticated after every check has succeeded.
	creds.SetAuthenticated(true)

	return true, creds, nil
}

func verifyPolicy(tkt *messages.Ticket, s *Settings) error {
	// ASVS v5.0.0-8.2.4 (L3 / PARTIAL): a ticket that works from any address is only refused with RequireHostAddr,
	// which isn't the default.
	// RFC4120 §5.3 (MAY / FULL): a service can refuse tickets without addresses with the RequireHostAddr setting.
	if s.RequireHostAddr() && !slices.ContainsFunc(tkt.DecryptedEncPart.CAddr, func(h types.HostAddress) bool {
		return h.AddrType != addrtype.NetBios || !s.IgnoreNetBIOSTicketAddresses()
	}) {
		return messages.NewKRBError(tkt.SName, tkt.Realm, errorcode.KRB_AP_ERR_BADADDR, "ticket does not contain HostAddress values required")
	}

	// RFC8062 §8 (MUST / PARTIAL): a service that has to record identities refuses anonymous clients with RefuseAnonymous,
	// which isn't the default.
	if etp := &tkt.DecryptedEncPart; s.RefuseAnonymous() && (etp.CName.IsAnonymous() || types.IsFlagSet(&etp.Flags, flags.Anonymous)) {
		return messages.NewKRBError(tkt.SName, tkt.Realm, errorcode.KDC_ERR_POLICY, "anonymous clients are not accepted")
	}

	return nil
}

func setPACCredentials(tkt *messages.Ticket, creds *credentials.Credentials, s *Settings) error {
	if s.disablePACDecoding {
		return nil
	}

	var opts []pac.ProcessOption

	if s.AcceptPACWithoutLogonInfo() {
		// Interoperability with MIT krb5 1.20 and later, not MS-PAC Section 2.4, which requires the logon
		// information buffer: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/3341cfa2-6ef5-42e0-b7bc-4544884bf399
		opts = append(opts, pac.AllowMissingLogonInfo())
	}

	// ASVS v5.0.0-6.8.2 (L2 / FULL): the signature of the service on the PAC is verified before its claims are used.
	// MS-KILE §3.4.5.3 (MUST / FULL): the PAC is looked for and its server signature verified, unless DecodePAC turns
	// it off.
	// MS-KILE §3.4.5.3 (MUST / NONE): KERB_AUTH_DATA_TOKEN_RESTRICTIONS and KERB_AUTH_DATA_LOOPBACK are not looked for.
	// They are ignored, as a server has to do when the client is on another machine.
	isPAC, p, err := tkt.GetPACType(s.Keytab, s.KeytabPrincipal(), s.Logger(), opts...)
	if isPAC && err != nil {
		return err
	}

	if isPAC {
		creds.SetADCredentials(adCredentials(p))
	}

	return nil
}

func replayCacheService(tkt *messages.Ticket, s *Settings) (sname types.PrincipalName, srealm string) {
	if kp := s.KeytabPrincipal(); kp != nil {
		return *kp, tkt.Realm
	}

	return tkt.SName, tkt.Realm
}

type badChannelBindingError struct {
	krberr messages.KRBError
}

// Error returns the description of the underlying KRB_ERROR.
func (e badChannelBindingError) Error() string {
	return e.krberr.Error()
}

// Unwrap exposes the sentinel and the KRB_ERROR so that [errors.Is](err, ErrBadChannelBinding) and
// [errors.As](err, &messages.KRBError{}) both succeed.
func (e badChannelBindingError) Unwrap() []error {
	return []error{ErrBadChannelBinding, e.krberr}
}

func newBadChannelBindingError(apReq *messages.APReq, etext string) error {
	return badChannelBindingError{
		krberr: messages.NewKRBError(apReq.Ticket.SName, apReq.Ticket.Realm, errorcode.KRB_AP_ERR_BADMATCH, etext),
	}
}

// ASVS v5.0.0-16.5.3 (L2 / FULL): a binding that is missing or can't be read is refused like one that doesn't match.
func verifyChannelBinding(apReq *messages.APReq, cb *gssapi.ChannelBinding) error {
	cksum := apReq.Authenticator.Cksum.Checksum

	if apReq.Authenticator.Cksum.CksumType != chksumtype.GSSAPI || len(cksum) < gssapi.ChecksumMinLen {
		return newBadChannelBindingError(apReq, "authenticator does not contain a GSSAPI checksum carrying channel bindings")
	}

	var c gssapi.AuthenticatorChecksum

	if err := c.Unmarshal(cksum); err != nil {
		if lgth, ok := errors.AsType[gssapi.ChecksumLgthError](err); ok {
			return newBadChannelBindingError(apReq, fmt.Sprintf("authenticator GSSAPI checksum %s", lgth.Error()))
		}

		return newBadChannelBindingError(apReq, fmt.Sprintf("authenticator GSSAPI checksum could not be read: %s", err.Error()))
	}

	// RFC1964 §1.1.1 (RECOMMENDED / NONE): the address in the bindings should be compared with those of the ticket.
	// Only the one of ClientAddress is.
	expected := cb.Bnd()

	// ASVS v5.0.0-11.2.4 (L3 / FULL): the comparison is in constant time.
	//
	// RFC2743 §1.1.6 (INFO / FULL): the bindings of both sides have to match.
	// RFC2744 §3.11 (INFO / FULL): the bindings of both sides have to match.
	if !hmac.Equal(c.Bnd[:], expected[:]) {
		return newBadChannelBindingError(apReq, "channel binding mismatch")
	}

	return nil
}

type badDelegationError struct {
	krberr messages.KRBError
}

// Error returns the description of the underlying KRB_ERROR.
func (e badDelegationError) Error() string {
	return e.krberr.Error()
}

// Unwrap exposes the sentinel and the KRB_ERROR.
func (e badDelegationError) Unwrap() []error {
	return []error{ErrBadDelegation, e.krberr}
}

func newBadDelegationError(apReq *messages.APReq, etext string) error {
	return badDelegationError{
		krberr: messages.NewKRBError(apReq.Ticket.SName, apReq.Ticket.Realm, errorcode.KRB_AP_ERR_INAPP_CKSUM, etext),
	}
}

// ASVS v5.0.0-16.5.3 (L2 / FULL): delegated credentials that can't be used are an error rather than ignored.
// ASVS v5.0.0-13.2.2 (L2 / NONE): a service can't refuse a delegated ticket, which gives it the whole identity of the
// client.
func extractDelegatedCredential(apReq *messages.APReq, creds *credentials.Credentials) error {
	cksum := apReq.Authenticator.Cksum.Checksum

	if apReq.Authenticator.Cksum.CksumType != chksumtype.GSSAPI || len(cksum) < gssapi.ChecksumMinLen {
		return nil
	}

	var c gssapi.AuthenticatorChecksum

	if err := c.Unmarshal(cksum); err != nil {
		if _, ok := errors.AsType[gssapi.ChecksumLgthError](err); ok {
			// RFC4121 §4.1.1 (MUST / PARTIAL): a checksum whose Bnd isn't 16 octets long doesn't have the required
			// format. It is accepted without its flags unless channel bindings are required.
			return nil
		}

		return newBadDelegationError(apReq, fmt.Sprintf("authenticator GSSAPI checksum %s", err.Error()))
	}

	if !c.Delegated() {
		return nil
	}

	var cred messages.KRBCred

	if err := cred.Unmarshal(c.Deleg); err != nil {
		return newBadDelegationError(apReq, fmt.Sprintf("delegated credential could not be read: %s", err.Error()))
	}

	if err := decryptDelegatedCredential(&cred, apReq); err != nil {
		return newBadDelegationError(apReq, err.Error())
	}

	cc, err := cred.CCache()
	if err != nil {
		return newBadDelegationError(apReq, fmt.Sprintf("delegated credential could not be used: %s", err.Error()))
	}

	creds.SetDelegatedCredentials(cc)

	return nil
}

func decryptDelegatedCredential(cred *messages.KRBCred, apReq *messages.APReq) error {
	keys := make([]types.EncryptionKey, 0, 2)

	// RFC4121 §4.1.1 (MUST / PARTIAL): the credential has to be encrypted in the session key. One encrypted in the
	// subkey of the initiator is accepted too.
	if len(apReq.Authenticator.SubKey.KeyValue) > 0 {
		keys = append(keys, apReq.Authenticator.SubKey)
	}

	// ASVS v5.0.0-9.1.3 (L1 / FULL): the only keys that are tried are those of this exchange.
	keys = append(keys, apReq.Ticket.DecryptedEncPart.Key)

	var err error

	// RFC4120 §3.6.2 (INFO / FULL): the subkey is tried before the session key of the ticket.
	for _, key := range keys {
		// RFC6448 §5 (MUST / FULL): an unencrypted KRB-CRED is only accepted from within the authenticator, which is
		// encrypted with the session key that only the client and the service have.
		if err = cred.DecryptEncPart(key); err == nil {
			return nil
		}
	}

	return fmt.Errorf("could not decrypt the delegated credential with the authenticator subkey or the ticket session key: %w", err)
}

func verifyChannelBindingSupport(apReq *messages.APReq) error {
	cksum := apReq.Authenticator.Cksum.Checksum

	if apReq.Authenticator.Cksum.CksumType != chksumtype.GSSAPI || len(cksum) < gssapi.ChecksumMinLen {
		return newBadChannelBindingError(apReq, "authenticator does not contain a GSSAPI checksum carrying channel bindings")
	}

	var c gssapi.AuthenticatorChecksum

	if err := c.Unmarshal(cksum); err != nil {
		return newBadChannelBindingError(apReq, fmt.Sprintf("authenticator GSSAPI checksum could not be read: %s", err.Error()))
	}

	if c.Bnd != ([16]byte{}) {
		return nil
	}

	// MS-KILE §3.4.5 (SHOULD / FULL): with RequireChannelBindingSupport, a request that has neither a channel binding
	// nor KERB_AP_OPTIONS_CBT is refused. The parameter is off by default.
	if types.ADAPOptionsFromAuthorizationData(apReq.Authenticator.AuthorizationData).Has(types.ADAPOptionsCBT) {
		return nil
	}

	return newBadChannelBindingError(apReq,
		"authenticator carries no channel binding and does not advertise KERB_AP_OPTIONS_CBT, so the client cannot bind to the outer channel")
}

// ASVS v5.0.0-15.3.1 (L1 / FULL): only the fields that an application needs are taken from the PAC.
// MS-KILE §3.4.5.3 (INFO / PARTIAL): the application gets the SIDs of the groups and the extra SIDs, but the user and
// the primary group only as RIDs.
// MS-KILE §3.4.5.3 (SHOULD / NONE): the claims of the user and the groups of the device are not passed on.
func adCredentials(p pac.PACType) credentials.ADCredentials {
	var ad credentials.ADCredentials

	// The logon information is absent only from a PAC accepted with AcceptPACWithoutLogonInfo.
	if v := p.KerbValidationInfo; v != nil {
		// MS-PAC §2.5 (SHOULD / PARTIAL): the application gets the logoff time, and has to warn the user itself.
		// MS-PAC §2.5 (INFO / PARTIAL): the kick off time is not passed on. The end time of the ticket, which the
		// credentials are valid until, takes its place.
		// MS-PAC §2.5 (INFO / NONE): a user ID of zero is passed on like any other, although the first extra SID is then
		// the one of the account.
		ad = credentials.ADCredentials{
			GroupMembershipSIDs: v.GetGroupMembershipSIDs(),
			LogOnTime:           v.LogOnTime.Time(),
			LogOffTime:          v.LogOffTime.Time(),
			PasswordLastSet:     v.PasswordLastSet.Time(),
			EffectiveName:       v.EffectiveName.Value,
			FullName:            v.FullName.Value,
			UserID:              int(v.UserID),
			PrimaryGroupID:      int(v.PrimaryGroupID),
			LogonServer:         v.LogonServer.Value,
			LogonDomainName:     v.LogonDomainName.Value,
			LogonDomainID:       v.LogonDomainID.String(),
		}
	}

	if d := p.S4UDelegationInfo; d != nil {
		// MS-SFU §2.2.4 (INFO / FULL): the application gets the services that the user was delegated through.
		// MS-SFU §5.1 (INFO / FULL): the application can see from these services that a ticket did not come from the
		// user.
		for _, s := range d.S4UTransitedServices {
			ad.DelegatedThrough = append(ad.DelegatedThrough, s.Value)
		}
	}

	return ad
}
