// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"errors"
	"fmt"
	"time"

	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/iana/flags"
	"github.com/go-krb5/krb5/krberror"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
)

// Impersonation is a service ticket this client obtained in another principal's name by S4U2Self and S4U2Proxy.
//
// It is what an initiator needs to authenticate to the service as that principal: the ticket, its session key and
// the name the ticket was issued to, which the authenticator has to repeat. See spnego.OnBehalfOf.
type Impersonation struct {
	Ticket     messages.Ticket
	SessionKey types.EncryptionKey
	CName      types.PrincipalName
	CRealm     string
	EndTime    time.Time
}

// Impersonate obtains a ticket to the service spn in the name of user, a principal of userRealm, without that user
// taking part: protocol transition (S4U2Self) followed by constrained delegation (S4U2Proxy), MS-SFU Sections 3.1.5.1
// and 3.1.5.2.
//
// The KDC decides whether this client may do it, and two separate permissions are involved. The protocol transition
// ticket is forwardable only for a service trusted to authenticate for delegation (MIT's ok_to_auth_as_delegate,
// Active Directory's TRUSTED_TO_AUTH_FOR_DELEGATION); without that, ErrEvidenceNotForwardable is returned before
// anything is asked of the target. The delegation itself is honored only towards services the KDC lists for this
// client (MIT's krbAllowedToDelegateTo, Active Directory's msDS-AllowedToDelegateTo); a refusal comes back as the
// KDC's KRB_ERROR, recoverable with [errors.As].
//
// The tickets are deliberately not added to the client's cache. They are in another principal's name, and handing
// one back from GetServiceTicket for this client's own requests would be a correctness bug. Callers that repeat an
// impersonation cache the result themselves, keyed by user and service, until EndTime.
//
// Only a user and a service of this client's own realm are supported: across realms the requests have to follow
// referrals, which is not implemented.
//
// ASVS v5.0.0-8.3.3 (L3 / FULL): the service sees and authorizes the user that a request is for, and not this client.
func (cl *Client) Impersonate(user types.PrincipalName, userRealm, spn string) (Impersonation, error) {
	var imp Impersonation

	evidence, self, err := cl.S4U2Self(user, userRealm)
	if err != nil {
		return imp, err
	}

	// ASVS v5.0.0-8.2.1 (L1 / FULL): nothing is asked of the target if the KDC didn't permit the delegation.
	// RFC4120 §2 (MUST / FULL): that the ticket is forwardable is confirmed before it is used as evidence.
	// MS-SFU §3.1.5.2.1 (SHOULD / FULL): S4U2proxy is not tried with a ticket from S4U2self that is not forwardable,
	// even where resource-based delegation would allow it.
	if !types.IsFlagSet(&self.Flags, flags.Forwardable) {
		return imp, fmt.Errorf("%w: the KDC trusts %s to act on behalf of %s@%s only towards itself; to reach %s it must also be trusted to authenticate for delegation (ok_to_auth_as_delegate)", ErrEvidenceNotForwardable, cl.Credentials.CName().PrincipalNameString(), user.PrincipalNameString(), userRealm, spn)
	}

	tkt, dep, err := cl.S4U2Proxy(evidence, user, userRealm, spn)
	if err != nil {
		return imp, err
	}

	return Impersonation{
		Ticket:     tkt,
		SessionKey: dep.Key,
		CName:      user,
		CRealm:     userRealm,
		EndTime:    dep.EndTime,
	}, nil
}

// S4U2Self obtains a ticket to this client's own principal in the name of user, a principal of userRealm: the
// protocol transition of MS-SFU Section 3.1.5.1. The ticket is returned with the decrypted part of the reply, whose
// flags say whether it is forwardable and so usable as evidence for S4U2Proxy.
//
// The request carries PA-S4U-X509-USER as well as PA-FOR-USER, and the KDC's confirmation of it in the reply is what
// shows the ticket is in the user's name (see messages.TGSRep.VerifyProtocolTransition). A KDC that does not support
// MS-SFU Section 2.2.2 returns no confirmation; the ticket is then decrypted with this client's own long-term key,
// from its keytab or password, and the name sealed inside it is checked instead. A client with neither, such as one
// loaded from a credential cache alone, cannot check the ticket and is refused.
func (cl *Client) S4U2Self(user types.PrincipalName, userRealm string) (messages.Ticket, messages.EncKDCRepPart, error) {
	var (
		tkt messages.Ticket
		dep messages.EncKDCRepPart
	)

	self, err := cl.home()
	if err != nil {
		return tkt, dep, err
	}

	realm := self.realm

	// ASVS v5.0.0-6.8.1 (L2 / FULL): a user of another realm is refused, and not taken for one with the same name here.
	// MS-SFU §3.1.5.1.1.2 (INFO / NONE): the realm of the user is not looked for. The caller has to give it.
	// MS-SFU §3.1.5.1.1.2 (MUST / NONE): a user of another realm is refused, as referrals are not followed.
	// MS-SFU §3.1.5.1.1.2 (SHOULD / NONE): an empty realm is refused rather than taken to be the realm of the service.
	// MS-SFU §3.1.5.1.2 (MUST / NONE): the name in the PA-S4U-X509-USER of the reply is not used for further requests,
	// as referrals are not followed.
	if userRealm != realm {
		return tkt, dep, fmt.Errorf("protocol transition for %s@%s: a user of another realm than %s is not supported", user.PrincipalNameString(), userRealm, realm)
	}

	// MS-SFU §3.1.3 (MUST / FULL): the service gets a TGT first if it has none.
	tgt, sessionKey, err := cl.sessionTGT(realm)
	if err != nil {
		return tkt, dep, err
	}

	req, err := messages.NewS4U2SelfTGSReq(self.name, realm, realm, cl.Config, tgt, sessionKey, user, userRealm)
	if err != nil {
		return tkt, dep, krberror.Errorf(err, krberror.KRBMsgError, "failed to generate an S4U2Self TGS_REQ")
	}

	rep, err := cl.onBehalfOfExchange(req, realm, sessionKey, user, userRealm)
	if err != nil {
		return tkt, dep, fmt.Errorf("protocol transition for %s@%s: %w", user.PrincipalNameString(), userRealm, err)
	}

	// ASVS v5.0.0-9.1.1 (L1 / FULL): the KDC has to confirm the user with a checksum, or the name sealed in the ticket
	// is checked instead.
	// ASVS v5.0.0-16.5.3 (L2 / FULL): a ticket that can't be checked in either way is refused.
	// MS-SFU §3.1.5.1.2 (MUST / FULL): a reply without PA-S4U-X509-USER is only accepted when the ticket can be
	// decrypted and is in the name of the user.
	if err = rep.VerifyProtocolTransition(req, sessionKey); errors.Is(err, messages.ErrProtocolTransitionUnconfirmed) {
		err = cl.verifySelfTicket(rep.Ticket, user, userRealm, err)
	}

	if err != nil {
		return tkt, dep, fmt.Errorf("protocol transition for %s@%s: %w", user.PrincipalNameString(), userRealm, err)
	}

	return rep.Ticket, rep.DecryptedEncPart, nil
}

func (cl *Client) decryptOwnTicket(tkt *messages.Ticket) error {
	et, err := crypto.GetEType(tkt.EncPart.EType)
	if err != nil {
		return err
	}

	key, _, err := cl.Key(et, tkt.EncPart.KVNO, nil)
	if err != nil {
		return err
	}

	return tkt.Decrypt(key)
}

func (cl *Client) verifySelfTicket(tkt messages.Ticket, user types.PrincipalName, userRealm string, unconfirmed error) error {
	if !cl.Credentials.HasKeytab() && !cl.Credentials.HasPassword() {
		return fmt.Errorf("%w, and without a keytab or password the ticket cannot be decrypted to check it", unconfirmed)
	}

	if err := cl.decryptOwnTicket(&tkt); err != nil {
		return fmt.Errorf("%w, and the ticket cannot be decrypted to check it: %w", unconfirmed, err)
	}

	// ASVS v5.0.0-2.2.3 (L2 / FULL): the ticket has to be for the user that was asked for.
	// ASVS v5.0.0-6.8.1 (L2 / FULL): the realm in the ticket has to match as well as the name.
	if !tkt.DecryptedEncPart.CName.Equal(user) || tkt.DecryptedEncPart.CRealm != userRealm {
		return fmt.Errorf("the KDC issued the ticket for %s@%s, not %s@%s", tkt.DecryptedEncPart.CName.PrincipalNameString(), tkt.DecryptedEncPart.CRealm, user.PrincipalNameString(), userRealm)
	}

	return nil
}

// S4U2Proxy obtains a ticket to the service spn in the name of user, the client of evidence: the constrained
// delegation of MS-SFU Section 3.1.5.2. evidence is a forwardable ticket to this client in the user's name, from
// S4U2Self or presented by the user. ErrEvidenceNotForwardable is returned for one that isn't forwardable, without asking
// the KDC. That is only known if the ticket is decrypted, or can be with the keytab or password of this client. The KDC
// decides otherwise.
func (cl *Client) S4U2Proxy(evidence messages.Ticket, user types.PrincipalName, userRealm, spn string) (messages.Ticket, messages.EncKDCRepPart, error) {
	var (
		tkt messages.Ticket
		dep messages.EncKDCRepPart
	)

	// MS-SFU §3.1.5.2.1 (SHOULD / PARTIAL): a ticket that is not forwardable is refused if it can be decrypted. One
	// from S4U2self is as well, as the KDC only takes that with the bit for resource-based delegation, which isn't sent.
	if cl.knownNotForwardable(evidence) {
		return tkt, dep, fmt.Errorf("constrained delegation to %s on behalf of %s@%s: %w", spn, user.PrincipalNameString(), userRealm, ErrEvidenceNotForwardable)
	}

	self, err := cl.home()
	if err != nil {
		return tkt, dep, err
	}

	realm := self.realm

	// A target the configuration places in another realm is refused before the KDC is asked. One it cannot place is
	// asked of this realm's KDC, and if that KDC answers with a referral the reply check refuses it.
	//
	// MS-SFU §3.1.5.2.2 (MUST / NONE): a referral is refused, so there is no request with the option cname-in-addl-tkt
	// to another realm.
	// MS-SFU §3.1.5.2.2 (SHOULD / NONE): a referral is refused rather than followed with S4U2proxy.
	princ := types.NewServicePrincipalName(spn)
	if r := cl.spnRealm(princ); r != "" && r != realm {
		return tkt, dep, fmt.Errorf("constrained delegation to %s: a service of another realm (%s) than %s is not supported", spn, r, realm)
	}

	// MS-SFU §3.1.3 (MUST / FULL): the service gets a TGT first if it has none.
	tgt, sessionKey, err := cl.sessionTGT(realm)
	if err != nil {
		return tkt, dep, err
	}

	req, err := messages.NewS4U2ProxyTGSReq(self.name, realm, realm, cl.Config, tgt, sessionKey, princ, evidence)
	if err != nil {
		return tkt, dep, krberror.Errorf(err, krberror.KRBMsgError, "failed to generate an S4U2Proxy TGS_REQ")
	}

	rep, err := cl.onBehalfOfExchange(req, realm, sessionKey, user, userRealm)
	if err != nil {
		return tkt, dep, fmt.Errorf("constrained delegation to %s on behalf of %s@%s: %w", spn, user.PrincipalNameString(), userRealm, err)
	}

	return rep.Ticket, rep.DecryptedEncPart, nil
}

func (cl *Client) knownNotForwardable(evidence messages.Ticket) bool {
	// Decrypt sets the key, so a ticket without one hasn't been decrypted.
	if len(evidence.DecryptedEncPart.Key.KeyValue) == 0 {
		if !cl.Credentials.HasKeytab() && !cl.Credentials.HasPassword() {
			return false
		}

		if err := cl.decryptOwnTicket(&evidence); err != nil {
			return false
		}
	}

	return !types.IsFlagSet(&evidence.DecryptedEncPart.Flags, flags.Forwardable)
}

func (cl *Client) onBehalfOfExchange(req messages.TGSReq, realm string, sessionKey types.EncryptionKey, user types.PrincipalName, userRealm string) (messages.TGSRep, error) {
	var rep messages.TGSRep

	b, err := req.Marshal()
	if err != nil {
		return rep, krberror.Errorf(err, krberror.EncodingError, "failed to marshal the TGS_REQ")
	}

	// MS-SFU §3.1.5.2.3 (SHOULD / NONE): a KDC_ERR_BADOPTION is returned to the caller, without a try with another KDC.
	r, err := cl.sendToKDC(b, realm)
	if err != nil {
		// Wrapped with %w rather than krberror.Errorf, which does not implement Unwrap: the caller needs errors.As
		// to recover a KRB_ERROR and tell a KDC refusal from a network failure.
		return rep, fmt.Errorf("the KDC did not issue the ticket: %w", err)
	}

	if err = rep.Unmarshal(r); err != nil {
		return rep, krberror.Errorf(err, krberror.EncodingError, "failed to process the TGS_REP")
	}

	// ASVS v5.0.0-9.1.1 (L1 / FULL): the reply is verified with the session key before its contents are used.
	if err = rep.DecryptEncPart(sessionKey); err != nil {
		return rep, krberror.Errorf(err, krberror.DecryptingError, "failed to decrypt the TGS_REP")
	}

	// ASVS v5.0.0-2.2.3 (L2 / FULL): the reply has to match the request and the user it was for.
	if ok, err := rep.VerifyOnBehalfOf(cl.Config, req, user, userRealm); !ok {
		return rep, krberror.Errorf(err, krberror.KRBMsgError, "the TGS_REP is not valid")
	}

	cl.Log("ticket for %s issued in the name of %s@%s (EndTime: %v)", rep.Ticket.SName.PrincipalNameString(), user.PrincipalNameString(), userRealm, rep.DecryptedEncPart.EndTime)

	return rep, nil
}
