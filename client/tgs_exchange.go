// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"errors"
	"fmt"

	"github.com/go-krb5/krb5/iana/flags"
	"github.com/go-krb5/krb5/krberror"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
)

// TGSREQGenerateAndExchange generates the TGS_REQ and performs a TGS exchange to retrieve a ticket to the specified SPN.
func (cl *Client) TGSREQGenerateAndExchange(spn types.PrincipalName, kdcRealm string, tgt messages.Ticket, sessionKey types.EncryptionKey, renewal bool) (tgsReq messages.TGSReq, tgsRep messages.TGSRep, err error) {
	tgsReq, tgsRep, _, err = cl.requestTicket(spn, kdcRealm, tgt, sessionKey, renewal, cl.originOf(tgt))

	return tgsReq, tgsRep, err
}

func (cl *Client) requestTicket(spn types.PrincipalName, kdcRealm string, tgt messages.Ticket, sessionKey types.EncryptionKey, renewal bool, o origin) (tgsReq messages.TGSReq, tgsRep messages.TGSRep, path origin, err error) {
	p := cl.principal()

	// MS-KILE §3.2.5.7 (INFO / NONE): the request has neither KERB_AUTH_DATA_LOOPBACK nor PA-PAC-OPTIONS, and a new TGT
	// from a full DC is not asked for when an RODC lacks the secrets.
	// MS-KILE §3.2.5.7 (SHOULD / PARTIAL): FAST is used when FASTArmor is set. There is no compound identity.
	tgsReq, err = messages.NewTGSReq(p.name, p.realm, kdcRealm, cl.Config, tgt, sessionKey, spn, renewal)
	if err != nil {
		return tgsReq, tgsRep, o, krberror.Errorf(err, krberror.KRBMsgError, "TGS Exchange Error: failed to generate a new TGS_REQ")
	}

	return cl.exchangeTGS(tgsReq, kdcRealm, sessionKey, 0, o)
}

// TGSExchange exchanges the provided TGS_REQ with the KDC to retrieve a TGS_REP.
// Referrals are automatically handled.
// The client's cache is updated with the ticket received.
func (cl *Client) TGSExchange(tgsReq messages.TGSReq, kdcRealm string, tgt messages.Ticket, sessionKey types.EncryptionKey, referral int) (messages.TGSReq, messages.TGSRep, error) {
	tgsReq, tgsRep, _, err := cl.exchangeTGS(tgsReq, kdcRealm, sessionKey, referral, cl.originOf(tgt))

	return tgsReq, tgsRep, err
}

func (cl *Client) exchangeTGS(tgsReq messages.TGSReq, kdcRealm string, sessionKey types.EncryptionKey, referral int, o origin) (messages.TGSReq, messages.TGSRep, origin, error) {
	tgsRep, _, err := cl.askTGS(tgsReq, kdcRealm, sessionKey)
	if errors.Is(err, messages.ErrNoFAST) {
		return tgsReq, tgsRep, o, fmt.Errorf("TGS Exchange Error: %w", err)
	}

	if e, ok := errors.AsType[messages.KRBError](err); ok {
		return tgsReq, tgsRep, o, krberror.Errorf(e, krberror.KDCError, "TGS Exchange Error: kerberos error response from KDC when requesting for %s", tgsReq.ReqBody.SName.PrincipalNameString())
	}

	if err != nil {
		return tgsReq, tgsRep, o, krberror.Errorf(err, krberror.KRBMsgError, "TGS Exchange Error: failed to get a TGS_REP")
	}

	// ASVS v5.0.0-2.2.3 (L2 / FULL): the reply has to match the request that was sent.
	if ok, err := tgsRep.Verify(cl.Config, tgsReq); !ok {
		return tgsReq, tgsRep, o, krberror.Errorf(err, krberror.EncodingError, "TGS Exchange Error: TGS_REP is not valid")
	}

	if len(tgsRep.Ticket.SName.NameString) > 0 && tgsRep.Ticket.SName.NameString[0] == tgsName && !tgsRep.Ticket.SName.Equal(tgsReq.ReqBody.SName) {
		// ASVS v5.0.0-15.2.2 (L2 / FULL): at most 6 referrals are followed.
		// RFC4120 §3.3.1 (INFO / FULL): a loop in the authentication path is not recognized as one, but ends at this
		// limit.
		if referral > 5 {
			return tgsReq, tgsRep, o, krberror.NewErrorf(krberror.KRBMsgError, "TGS Exchange Error: maximum number of referrals exceeded")
		}
		// Server referral https://tools.ietf.org/html/rfc6806.html#section-8
		// The TGS Rep contains a TGT for another domain as the service resides in that domain.
		//
		// RFC4120 §3.3.1 (MAY / FULL): the ticket for the closer realm is kept and used for later requests to that
		// realm.
		// RFC4120 §3.3.1 (SHOULD / NONE): whether the realms on the way to the closer realm are trusted is not
		// considered when its ticket is used again.
		// RFC6806 §8 (MAY / FULL): the referral is followed to the next realm, also when canonicalization was not asked
		// for.
		// RFC6806 §9 (MAY / FULL): the next request is for the realm of the referral.
		// RFC6806 §10 (SHOULD / NONE): the ticket for the other realm is kept, but not which service it was a referral
		// for. The next request for that service asks the first realm again.
		if err = cl.addSession(tgsRep.Ticket, tgsRep.DecryptedEncPart, o); err != nil {
			return tgsReq, tgsRep, o, err
		}

		o.okAsDelegate = o.okAsDelegate && types.IsFlagSet(&tgsRep.DecryptedEncPart.Flags, flags.OKAsDelegate)

		// RFC4120 §3.3.1 (MAY / NONE): the path that the KDC chooses is followed without a check, and the client cannot
		// choose one, as there is no support for capaths.
		// MS-KILE §3.1.5.10 (MUST / FULL): a referral to another realm is followed until the realm of the service is
		// reached.
		realm := tgsRep.Ticket.SName.NameString[len(tgsRep.Ticket.SName.NameString)-1]
		referral++

		tgsReq, err = cl.referredRequest(tgsReq, tgsRep, realm)
		if err != nil {
			return tgsReq, tgsRep, o, err
		}

		return cl.exchangeTGS(tgsReq, realm, tgsRep.DecryptedEncPart.Key, referral, o)
	}

	// RFC4120 §3.7 (INFO / NONE): the client should note that a ticket is for user-to-user authentication. It is stored
	// like any other, so a later request for the same service gets it as well.
	cl.keepTicket(tgsRep.Ticket, tgsRep.DecryptedEncPart, o)

	return tgsReq, tgsRep, o, nil
}

// What every exchange with a ticket granting service has in common. The key it returns is the one that the KDC replies
// with, which is the session key or the subkey of the request.
func (cl *Client) askTGS(req messages.TGSReq, realm string, sessionKey types.EncryptionKey) (rep messages.TGSRep, replyKey types.EncryptionKey, err error) {
	var armor *messages.FASTArmor

	sent, replyKey := req, sessionKey

	// A KDC without FAST for these requests ignores what is in it, so that it can't be used just in case.
	if cl.settings.armor != nil && !cl.settings.nonconformingFAST {
		var f messages.FASTArmor

		if sent, f, replyKey, err = req.Armor(sessionKey); err != nil {
			return rep, replyKey, err
		}

		armor = &f
	}

	b, err := sent.Marshal()
	if err != nil {
		return rep, replyKey, krberror.Errorf(err, krberror.EncodingError, "failed to marshal the TGS_REQ")
	}

	r, err := cl.sendToKDC(b, realm)
	if e, ok := err.(messages.KRBError); ok {
		// Wrapped with %w rather than krberror.Errorf, which does not implement Unwrap: the callers need errors.As to tell
		// a refusal of the KDC from a network failure.
		return rep, replyKey, fmt.Errorf("the KDC did not issue the ticket: %w", cl.tgsError(armor, e, req.ReqBody.Nonce, realm))
	}

	if err != nil {
		return rep, replyKey, krberror.Errorf(err, krberror.NetworkingError, "failed to send the TGS_REQ to the KDC")
	}

	if err = rep.Unmarshal(r); err != nil {
		return rep, replyKey, krberror.Errorf(err, krberror.EncodingError, "failed to process the TGS_REP")
	}

	// ASVS v5.0.0-9.1.1 (L1 / FULL): the reply is verified with the session key, or a key made from it, before its
	// contents are used.
	if armor == nil {
		err = rep.DecryptEncPart(sessionKey)
	} else if err = rep.Unarmor(*armor, sent); err == nil || cl.acceptsNoFAST(err, realm) {
		err = rep.DecryptEncPartWithSubkey(replyKey)
	}

	if errors.Is(err, messages.ErrNoFAST) {
		return rep, replyKey, err
	}

	if err != nil {
		return rep, replyKey, krberror.Errorf(err, krberror.DecryptingError, "failed to decrypt the TGS_REP")
	}

	return rep, replyKey, nil
}

func (cl *Client) tgsError(armor *messages.FASTArmor, e messages.KRBError, nonce int, realm string) error {
	err := protectedError(armor, e, nonce)
	if cl.acceptsNoFAST(err, realm) {
		return e
	}

	return err
}

// RFC6113 §5.4.3 (MAY / PARTIAL): FASTArmor is about the realm of the client. The KDC of another realm can do without
// FAST. Its reply still has to be encrypted with the subkey, and a KDC with FAST strengthens that, so that removing the
// PA-FX-FAST from its reply makes it useless.
func (cl *Client) acceptsNoFAST(err error, realm string) bool {
	return errors.Is(err, messages.ErrNoFAST) && realm != cl.principal().realm
}

func (cl *Client) referredRequest(req messages.TGSReq, rep messages.TGSRep, realm string) (messages.TGSReq, error) {
	p := cl.principal()

	if types.IsFlagSet(&req.ReqBody.KDCOptions, flags.EncTktInSkey) && len(req.ReqBody.AdditionalTickets) > 0 {
		return messages.NewUser2UserTGSReq(p.name, realm, cl.Config, rep.Ticket, rep.DecryptedEncPart.Key, req.ReqBody.SName, req.Renewal, req.ReqBody.AdditionalTickets[0])
	}

	return messages.NewTGSReq(p.name, p.realm, realm, cl.Config, rep.Ticket, rep.DecryptedEncPart.Key, req.ReqBody.SName, req.Renewal)
}

func (cl *Client) keepTicket(tkt messages.Ticket, dep messages.EncKDCRepPart, o origin) {
	added := cl.cache.add(CacheEntry{
		SPN:              tkt.SName.PrincipalNameString(),
		Ticket:           tkt,
		AuthTime:         dep.AuthTime,
		StartTime:        dep.StartTime,
		EndTime:          dep.EndTime,
		RenewTill:        dep.RenewTill,
		SessionKey:       dep.Key,
		SupportedETypes:  types.SupportedETypesFromPAData(dep.EncPAData),
		TicketFlags:      dep.Flags,
		okAsDelegatePath: o.okAsDelegate,
	}, o.cache)
	if added {
		cl.Log("ticket added to cache for %s (EndTime: %v)", tkt.SName.PrincipalNameString(), dep.EndTime)
	}
}

// GetServiceTicket makes a request to get a service ticket for the SPN specified
// SPN format: <SERVICE>/<FQDN> Eg. HTTP/www.example.com
// The ticket will be added to the client's ticket cache.
//
// ASVS v5.0.0-9.2.4 (L2 / FULL): each service has a ticket of its own, encrypted with its key.
func (cl *Client) GetServiceTicket(spn string) (messages.Ticket, types.EncryptionKey, error) {
	var (
		tkt  messages.Ticket
		skey types.EncryptionKey
	)

	if tkt, skey, ok := cl.GetCachedTicket(spn); ok {
		// Already a valid ticket in the cache.
		return tkt, skey, nil
	}

	princ := types.NewServicePrincipalName(spn)
	// RFC4120 §3.3.1 (MUST / FULL): the realm of the service is taken from the domain_realm section of the
	// configuration, and if it has none the KDC of the client is asked. DNS is not used for it.
	realm := cl.spnRealm(princ)

	// if we don't know the SPN's realm, ask the client realm's KDC.
	if realm == "" {
		home, err := cl.home()
		if err != nil {
			return tkt, skey, err
		}

		realm = home.realm
	}

	tgt, skey, o, err := cl.sessionTGTPath(realm)
	if err != nil {
		return tkt, skey, err
	}

	_, tgsRep, _, err := cl.requestTicket(princ, realm, tgt, skey, false, o)
	if err != nil {
		return tkt, skey, err
	}

	return tgsRep.Ticket, tgsRep.DecryptedEncPart.Key, nil
}
