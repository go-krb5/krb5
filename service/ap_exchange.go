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
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/pac"
	"github.com/go-krb5/krb5/types"
)

func transitedOptions(s *Settings) (opts []messages.VerifyOption) {
	if r := s.PermittedTransitedRealms(); len(r) > 0 {
		opts = append(opts, messages.PermitTransitedRealms(r...))
	}

	if s.AcceptUncheckedTransitedRealms() {
		// Interoperability, not RFC 4120 Section 2.7, which has the realms transited checked:
		// https://www.rfc-editor.org/rfc/rfc4120#section-2.7
		opts = append(opts, messages.AcceptUncheckedTransitedRealms())
	}

	return opts
}

// VerifyAPREQ verifies an AP_REQ sent to the service. Returns a boolean for if the AP_REQ is valid and the client's principal name and realm.
//
// The credentials are returned only when the AP_REQ is valid. When it is not, they are nil, so that nothing marked
// authenticated is handed back together with an error.
//
// ASVS v5.0.0-7.2.1, v5.0.0-8.3.1: The client is authenticated by the service with its own key.
//
// ASVS v5.0.0-16.5.3: No credentials are returned with an error.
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

	opts = append(opts, transitedOptions(s)...)

	// ASVS v5.0.0-6.8.2, v5.0.0-9.1.1, v5.0.0-9.2.1, v5.0.0-9.2.3: The ticket has to be from the KDC, for this service
	// and valid now, and the client has to have its key.
	ok, err := apReq.Verify(s.Keytab, s.MaxClockSkew(), s.ClientAddress(), s.KeytabPrincipal(), opts...)
	if err != nil || !ok {
		return false, nil, err
	}

	// ASVS v5.0.0-8.2.4: A ticket that works from any address is refused if the service requires addresses.
	if s.RequireHostAddr() && !slices.ContainsFunc(apReq.Ticket.DecryptedEncPart.CAddr, func(h types.HostAddress) bool {
		return h.AddrType != addrtype.NetBios || !s.IgnoreNetBIOSTicketAddresses()
	}) {
		return false, nil,
			messages.NewKRBError(apReq.Ticket.SName, apReq.Ticket.Realm, errorcode.KRB_AP_ERR_BADADDR, "ticket does not contain HostAddress values required")
	}

	if cb := s.RequireChannelBinding(); cb != nil {
		// ASVS v5.0.0-12.3.5: The client has to be at the other end of the same TLS connection.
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
	// ASVS v5.0.0-6.8.3: A ticket and authenticator that were presented before are refused.
	if rc.isReplay(sname, srealm, apReq.Authenticator, newAuthenticatorHash(apReq.EncryptedAuthenticator), distinct) {
		return false, nil,
			messages.NewKRBError(apReq.Ticket.SName, apReq.Ticket.Realm, errorcode.KRB_AP_ERR_REPEAT, "replay detected")
	}

	creds := credentials.NewFromPrincipalName(apReq.Ticket.DecryptedEncPart.CName, apReq.Ticket.DecryptedEncPart.CRealm)
	creds.SetAuthTime(time.Now().UTC())
	// ASVS v5.0.0-7.3.2: The identity isn't valid for longer than the ticket.
	creds.SetValidUntil(apReq.Ticket.DecryptedEncPart.EndTime)

	if err = extractDelegatedCredential(apReq, creds); err != nil {
		return false, nil, err
	}

	if err = setPACCredentials(&apReq.Ticket, creds, s); err != nil {
		return false, nil, err
	}

	// ASVS v5.0.0-2.3.1, v5.0.0-16.5.3: The client is only authenticated after every check has succeeded.
	creds.SetAuthenticated(true)

	return true, creds, nil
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

	// ASVS v5.0.0-6.8.2: The signature of the PAC is validated before its claims are used.
	isPAC, p, err := tkt.GetPACType(s.Keytab, s.KeytabPrincipal(), s.Logger(), opts...)
	if isPAC && err != nil {
		return err
	}

	if isPAC {
		creds.SetADCredentials(adCredentials(p))
	}

	return nil
}

// ASVS v5.0.0-6.8.3: The name is one that a client cannot change, so a changed ticket isn't taken for a new one.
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

// ASVS v5.0.0-12.3.5, v5.0.0-16.5.3: A binding that is missing or cannot be read is refused like one that doesn't
// match.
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

	expected := cb.Bnd()

	// ASVS v5.0.0-11.2.4: The comparison is in constant time.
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

// ASVS v5.0.0-16.5.3: Delegated credentials that cannot be used are an error rather than ignored.
//
// MISS ASVS v5.0.0-13.2.2, v5.0.0-14.2.6: Only what is needed should be accepted. A service cannot refuse a delegated
// ticket, which gives it the whole identity of the client.
func extractDelegatedCredential(apReq *messages.APReq, creds *credentials.Credentials) error {
	cksum := apReq.Authenticator.Cksum.Checksum

	if apReq.Authenticator.Cksum.CksumType != chksumtype.GSSAPI || len(cksum) < gssapi.ChecksumMinLen {
		return nil
	}

	var c gssapi.AuthenticatorChecksum

	if err := c.Unmarshal(cksum); err != nil {
		if _, ok := errors.AsType[gssapi.ChecksumLgthError](err); ok {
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

	if len(apReq.Authenticator.SubKey.KeyValue) > 0 {
		keys = append(keys, apReq.Authenticator.SubKey)
	}

	// ASVS v5.0.0-9.1.3: The keys are only those of this exchange.
	keys = append(keys, apReq.Ticket.DecryptedEncPart.Key)

	var err error

	for _, key := range keys {
		if err = cred.DecryptEncPart(key); err == nil {
			return nil
		}
	}

	return fmt.Errorf("could not decrypt the delegated credential with the authenticator subkey or the ticket session key: %w", err)
}

// MISS ASVS v5.0.0-12.3.5: A client that supports binding but sent none is accepted, so relaying isn't prevented.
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

	if types.ADAPOptionsFromAuthorizationData(apReq.Authenticator.AuthorizationData).Has(types.ADAPOptionsCBT) {
		return nil
	}

	return newBadChannelBindingError(apReq,
		"authenticator carries no channel binding and does not advertise KERB_AP_OPTIONS_CBT, so the client cannot bind to the outer channel")
}

// ASVS v5.0.0-15.3.1: Only the fields that an application needs are taken from the PAC.
func adCredentials(p pac.PACType) credentials.ADCredentials {
	var ad credentials.ADCredentials

	// The logon information is absent only from a PAC accepted with AcceptPACWithoutLogonInfo.
	if v := p.KerbValidationInfo; v != nil {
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
		for _, s := range d.S4UTransitedServices {
			ad.DelegatedThrough = append(ad.DelegatedThrough, s.Value)
		}
	}

	return ad
}
