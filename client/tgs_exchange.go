// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package client

import (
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
	// MS-KILE §3.2.5.7 (SHOULD / NONE): there is no FAST and no compound identity.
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
	var tgsRep messages.TGSRep

	b, err := tgsReq.Marshal()
	if err != nil {
		return tgsReq, tgsRep, o, krberror.Errorf(err, krberror.EncodingError, "TGS Exchange Error: failed to marshal TGS_REQ")
	}

	r, err := cl.sendToKDC(b, kdcRealm)
	if err != nil {
		if _, ok := err.(messages.KRBError); ok {
			return tgsReq, tgsRep, o, krberror.Errorf(err, krberror.KDCError, "TGS Exchange Error: kerberos error response from KDC when requesting for %s", tgsReq.ReqBody.SName.PrincipalNameString())
		}

		return tgsReq, tgsRep, o, krberror.Errorf(err, krberror.NetworkingError, "TGS Exchange Error: issue sending TGS_REQ to KDC")
	}

	err = tgsRep.Unmarshal(r)
	if err != nil {
		return tgsReq, tgsRep, o, krberror.Errorf(err, krberror.EncodingError, "TGS Exchange Error: failed to process the TGS_REP")
	}

	// ASVS v5.0.0-9.1.1 (L1 / FULL): the reply is verified with the session key before its contents are used.
	err = tgsRep.DecryptEncPart(sessionKey)
	if err != nil {
		return tgsReq, tgsRep, o, krberror.Errorf(err, krberror.EncodingError, "TGS Exchange Error: failed to process the TGS_REP")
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
