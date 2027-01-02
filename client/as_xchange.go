// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"errors"
	"fmt"
	"slices"

	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/crypto/etype"
	"github.com/go-krb5/krb5/iana/errorcode"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/iana/patype"
	"github.com/go-krb5/krb5/krberror"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
)

type asConversation struct {
	cl *Client

	// What protects the messages, or nil without FAST.
	armor *messages.FASTArmor

	// The error that the next request answers, or nil if there is none yet.
	krberr *messages.KRBError

	// Whether the next request has no guessed pre-authentication data, and whether the conversation is a second one.
	withoutGuess bool
	restarted    bool

	// What the next request has with a certificate, and what the last one had.
	pkinit pkinitState

	spake spakeState
}

// ASExchange performs an AS exchange for the client to retrieve a TGT.
func (cl *Client) ASExchange(realm string, asReq messages.ASReq, referral int) (messages.ASRep, error) {
	if ok, err := cl.IsConfigured(); !ok {
		return messages.ASRep{}, krberror.Errorf(err, krberror.ConfigError, "AS Exchange cannot be performed")
	}

	armor, err := cl.fastArmor(realm)
	if err != nil {
		return messages.ASRep{}, err
	}

	c := asConversation{cl: cl, armor: armor, spake: cl.newSPAKEState(realm)}

	for {
		rep, err := c.exchange(&asReq, realm)
		if err == nil {
			cl.settings.preAuthPAData.store(cl.Credentials.CName(), cl.Credentials.Domain(), rep.PAData)

			return rep, nil
		}

		e, ok := err.(messages.KRBError)
		if !ok {
			return messages.ASRep{}, err
		}

		// RFC4120 §3.1.6 (INFO / FULL): the errors that ask for pre-authentication or name another realm are handled
		// here, and all others are returned to the application.
		//
		// ASVS v5.0.0-1.3.6 (L2 / PARTIAL): the realm in this error decides which KDC gets the next request, and DNS names
		// it by default. Without FASTArmor nothing authenticates the error. Set dns_lookup_kdc = false to only use the
		// realms of the configuration.
		if e.ErrorCode == errorcode.KDC_ERR_WRONG_REALM && c.krberr == nil && !cl.anonymous {
			// Client referral https://tools.ietf.org/html/rfc6806.html#section-7
			//
			// ASVS v5.0.0-15.2.2 (L2 / FULL): at most 6 client referrals are followed.
			if referral > 5 {
				return messages.ASRep{}, krberror.Errorf(err, krberror.KRBMsgError, "maximum number of client referrals exceeded")
			}

			if err = asReq.ReqBody.RenewNonce(); err != nil {
				return messages.ASRep{}, err
			}

			// RFC6806 §7 (SHOULD / FULL): the request is made to the realm of the error, until the realm of the client
			// is found or the limit is reached.
			// RFC6806 §7 (INFO / NONE): no policy limits the realms that a client can be referred to. The referral is
			// also followed when canonicalization was not asked for.
			// RFC4120 §5.9 (SHOULD / PARTIAL): the realm that this unauthenticated error names is used, as RFC 6806 has
			// it. The encryption type and salt of an error that requires pre-authentication are used as well. The clock
			// is not set from an error.
			// MS-KILE §3.1.5.10 (MUST / FULL): a referral of the client to another realm is followed.
			return cl.ASExchange(e.CRealm, referralASReq(asReq, e.CRealm), referral+1)
		}

		if !c.next(e) {
			return messages.ASRep{}, krberror.Errorf(err, krberror.KDCError, "AS Exchange Error: kerberos error response from KDC")
		}

		// RFC4120 §5.4.1 (MUST / FULL): each request has a nonce of its own.
		// RFC6113 §5.4.3 (SHOULD / FULL): each message of a conversation has a nonce of its own.
		if err = asReq.ReqBody.RenewNonce(); err != nil {
			return messages.ASRep{}, err
		}
	}
}

func (cl *Client) fastArmor(realm string) (*messages.FASTArmor, error) {
	host := cl.settings.armor
	if host == nil {
		return nil, nil
	}

	// RFC6113 §5.4.1.1 (MUST / FULL): the ticket is for the ticket granting service of the realm that the request goes to.
	tgt, sessionKey, err := host.sessionTGT(realm)
	if err != nil {
		return nil, fmt.Errorf("the host has no ticket for %s to protect the request with: %w", realm, err)
	}

	p := host.principal()

	armor, err := messages.NewFASTArmor(tgt, sessionKey, p.realm, p.name)
	if err != nil {
		return nil, err
	}

	armor.AcceptNonconforming = cl.settings.nonconformingFAST

	return &armor, nil
}

func (c *asConversation) exchange(asReq *messages.ASReq, realm string) (messages.ASRep, error) {
	if err := c.setPAData(asReq); err != nil {
		return messages.ASRep{}, krberror.Errorf(err, krberror.KRBMsgError, "AS Exchange Error: issue with setting PAData on AS_REQ")
	}

	rep, err := c.send(*asReq, realm)
	if errors.Is(err, errWithoutPKINIT) && c.pkinit.insist() {
		if err = asReq.ReqBody.RenewNonce(); err != nil {
			return messages.ASRep{}, err
		}

		return c.exchange(asReq, realm)
	}

	return rep, err
}

func (c *asConversation) send(asReq messages.ASReq, realm string) (messages.ASRep, error) {
	var (
		rep messages.ASRep
		err error
	)

	sent := asReq

	if c.armor != nil {
		if sent, err = asReq.Armor(*c.armor); err != nil {
			return rep, err
		}
	}

	b, err := sent.Marshal()
	if err != nil {
		return rep, krberror.Errorf(err, krberror.EncodingError, "AS Exchange Error: failed marshaling AS_REQ")
	}

	rb, err := c.cl.sendToKDC(b, realm)
	if err != nil {
		if e, ok := err.(messages.KRBError); ok {
			return rep, protectedError(c.armor, e, sent.ReqBody.Nonce)
		}

		return rep, krberror.Errorf(err, krberror.NetworkingError, "AS Exchange Error: failed sending AS_REQ to KDC")
	}

	if err = rep.Unmarshal(rb); err != nil {
		return rep, krberror.Errorf(err, krberror.EncodingError, "AS Exchange Error: failed to process the AS_REP")
	}

	if c.armor != nil {
		if err = rep.Unarmor(*c.armor, sent); err != nil {
			return rep, err
		}
	}

	if c.cl.usesPKINIT() {
		if err = c.setReplyKey(&rep, asReq, b); err != nil {
			return rep, fmt.Errorf("AS Exchange Error: %w", err)
		}
	}

	if c.spake.replyKey != nil {
		rep.SetReplyKey(*c.spake.replyKey)
	}

	if err = c.cl.verifyASRep(&rep, asReq, c.krberr); err != nil {
		return rep, err
	}

	return rep, c.verifyContribution(rep)
}

func protectedError(armor *messages.FASTArmor, e messages.KRBError, nonce int) error {
	if armor == nil {
		return e
	}

	inner, err := armor.Error(e, nonce)
	if errors.Is(err, messages.ErrNoFAST) {
		// RFC6113 §5.4.4 (MAY / FULL): an error without FAST ends the exchange, and is only returned to show what
		// happened.
		return fmt.Errorf("%w: %w", err, e)
	}

	if err != nil {
		return err
	}

	// ASVS v5.0.0-9.1.1 (L1 / FULL): with FASTArmor only errors that the KDC has protected are acted on.
	return inner
}

func (c *asConversation) next(e messages.KRBError) bool {
	if c.cl.usesPKINIT() {
		return c.nextPKINIT(e)
	}

	switch e.ErrorCode {
	case errorcode.KDC_ERR_PREAUTH_REQUIRED, errorcode.KDC_ERR_PREAUTH_FAILED:
		// What the KDC asked for was sent already, unless that was only the offer of SPAKE.
		if c.krberr != nil {
			return c.withoutSPAKE(e)
		}

		guessed := c.guesses()
		c.answerSPAKEGuess(e)

		if e.ErrorCode == errorcode.KDC_ERR_PREAUTH_FAILED && !hasKeyHint(e) {
			// RFC6113 §2 (MUST / FULL): when a guess fails and the error doesn't say what was expected, the
			// request is sent again without it, to get KDC_ERR_PREAUTH_REQUIRED and its e-data.
			c.withoutGuess = true

			return guessed
		}

		// From now on assume this client will need to do this pre-auth and set the PAData.
		c.cl.settings.assumePreAuthentication.Store(true)

		// RFC6113 §2 (SHOULD / FULL): the pre-authentication information of either error is used for one more request.
		// RFC4120 §3.1.3 (INFO / FULL): the request is sent once more, with a key made from what the METHOD-DATA of the
		// error has.
		// RFC4120 §8.1 (SHOULD / FULL): the request is sent again with an encrypted timestamp when the KDC requires
		// pre-authentication.
		c.krberr = &e

		return true
	case errorcode.KDC_ERR_PREAUTH_EXPIRED:
		// RFC6113 §5.2 (SHOULD / FULL): a new conversation is started, once. Its first request has neither the cookie nor
		// anything else from before.
		// RFC6113 §5.2 (MAY / PARTIAL): only this error has the client start again without a cookie. A missing cookie is
		// not taken as the end of the conversation.
		if c.restarted {
			return false
		}

		c.krberr, c.withoutGuess, c.restarted = nil, true, true
		c.spake.support, c.spake.replyKey = nil, nil

		return true
	case errorcode.KDC_ERR_MORE_PREAUTH_DATA_REQUIRED:
		// RFC6113 §5.2 (INFO / FULL): the conversation goes on when a mechanism needs another round trip, which only
		// SPAKE does.
		// RFC9588 §3.3 (MUST / FULL): the error has the challenge of the KDC.
		return c.nextSPAKE(e)
	default:
		return false
	}
}

func hasKeyHint(e messages.KRBError) bool {
	var hints types.PADataSequence

	return hints.Unmarshal(e.EData) == nil && slices.ContainsFunc(hints, isKeyPAData)
}

func (c *asConversation) guesses() bool {
	return c.krberr == nil && !c.withoutGuess && c.cl.settings.AssumePreAuthentication() &&
		(c.spake.enabled() || c.armor != nil || !c.spake.withoutTimestamp)
}

func (cl *Client) verifyASRep(rep *messages.ASRep, asReq messages.ASReq, krberr *messages.KRBError) error {
	if err := cl.addKeyPAData(rep, krberr); err != nil {
		return krberror.Errorf(err, krberror.EncodingError, "AS Exchange Error: failed to process the AS_REP")
	}

	// ASVS v5.0.0-12.3.5 (L3 / PARTIAL): the KDC is authenticated, as only it has the key of the client, and the nonce
	// prevents a replay. Only a login with a certificate has public-key cryptography.
	if ok, err := rep.Verify(cl.Config, cl.Credentials, asReq); errors.Is(err, messages.ErrUnstrengthenedKey) {
		return fmt.Errorf("AS Exchange Error: %w", err)
	} else if !ok {
		return krberror.Errorf(err, krberror.KRBMsgError, "AS Exchange Error: AS_REP is not valid or client password/keytab incorrect")
	}

	return nil
}

// RFC 4120 Section 3.1.3 has the KDC give the salt and parameters of the key "in a KRB-ERROR or in an AS-REP", so those
// of the error count when the reply has none: https://www.rfc-editor.org/rfc/rfc4120#section-3.1.3
//
// ASVS v5.0.0-9.1.1 (L1 / FULL): what comes from the unauthenticated error only makes the key that the reply is then
// verified with.
func (cl *Client) addKeyPAData(rep *messages.ASRep, krberr *messages.KRBError) error {
	// RFC4120 §3.1.3 (INFO / FULL): the salt and parameters can be in the error, in the reply or in both, and those of
	// the reply are preferred.
	// RFC4120 §5.2.7.4 (MAY / FULL): ETYPE-INFO in the reply is used for its key.
	// RFC4120 §5.2.7.5 (MAY / FULL): ETYPE-INFO2 in the reply is used for its key.
	if !cl.Credentials.HasPassword() || slices.ContainsFunc(rep.PAData, isKeyPAData) {
		return nil
	}

	pas, err := cl.keyPAData(krberr)
	if err != nil {
		return err
	}

	for _, pa := range paDataForEType(pas, rep.EncPart.EType) {
		if isKeyPAData(pa) {
			rep.PAData = append(rep.PAData, pa)
		}
	}

	return nil
}

func isKeyPAData(pa types.PAData) bool {
	return pa.PADataType == patype.PA_ETYPE_INFO2 || pa.PADataType == patype.PA_ETYPE_INFO || pa.PADataType == patype.PA_PW_SALT
}

func referralASReq(req messages.ASReq, realm string) messages.ASReq {
	// RFC6806 §7 (MUST / FULL): the client name of the first request is kept, and that of the error is not used.
	req.ReqBody.Realm = realm
	req.PAData = types.PADataSequence{}

	if len(req.ReqBody.SName.NameString) > 0 && req.ReqBody.SName.NameString[0] == tgsName {
		req.ReqBody.SName = types.PrincipalName{
			NameType:   nametype.KRB_NT_SRV_INST,
			NameString: []string{tgsName, realm},
		}
	}

	return req
}

func (c *asConversation) setPAData(req *messages.ASReq) error {
	var kept types.PADataSequence

	for _, pa := range req.PAData {
		switch pa.PADataType {
		case patype.PA_REQ_ENC_PA_REP, patype.PA_ENC_TIMESTAMP, patype.PA_ENCRYPTED_CHALLENGE, patype.PA_FX_COOKIE,
			patype.PA_PK_AS_REQ, patype.PA_AS_FRESHNESS, patype.PA_SPAKE:
		default:
			kept = append(kept, pa)
		}
	}

	// MS-KILE §2.2.3 (INFO / NONE): the client cannot ask for tickets with or without a PAC.
	// MS-KILE §3.1.5.1 (INFO / NONE): there is no PA-PAC-REQUEST, so whether there is a PAC is left to the KDC.
	// MS-KILE §3.2.5.5 (INFO / NONE): the PA-PAC-REQUEST that a client always includes is not sent.
	// MS-KILE §3.2.5.5 (SHOULD / NONE): there is no PA-PAC-OPTIONS to ask for claims.
	req.PAData = kept

	// RFC4120 §1.5.2 (INFO / FULL): this element tells the KDC that the client understands the extension, so that it is
	// only used then.
	// RFC6806 §11 (MUST / FULL): every AS request has PA-REQ-ENC-PA-REP, unless the DisablePAFXFAST setting is used.
	// RFC6806 §11 (SHOULD / FULL): its value is empty.
	// RFC6806 §6 (SHOULD / PARTIAL): the exchange is only protected with FAST when FASTArmor is set.
	if !c.cl.settings.DisablePAFXFAST() {
		req.PAData = append(req.PAData, types.PAData{PADataType: patype.PA_REQ_ENC_PA_REP})
	}

	// RFC6113 §3.1 (MUST / FULL): a client with PKINIT sends neither an encrypted timestamp nor an encrypted challenge.
	// RFC6113 §3.3 (SHOULD / FULL): PKINIT is the only mechanism of its exchange, so none has used the reply key before.
	if c.cl.usesPKINIT() {
		return c.addPKINIT(req)
	}

	// RFC6113 §2 (MAY / FULL): the first request has padata when the option is set or the KDC has asked for it before.
	// RFC4120 §3.1 (SHOULD / FULL): the request proves that the client has the key, as soon as the KDC asks for it or
	// from the start with AssumePreAuthentication.
	// MS-KILE §3.1.5.1 (MUST / PARTIAL): the first request only has PA-ENC-TIMESTAMP with AssumePreAuthentication or
	// after an earlier one. Otherwise it is in the second request, when the KDC asks for it.
	// MS-KILE §3.1.5.4 (SHOULD / FULL): the client pre-authenticates as soon as the KDC asks for it.
	if c.krberr != nil || c.guesses() {
		pa, err := c.preAuthenticate(req)
		if err != nil {
			return err
		}

		req.PAData = append(req.PAData, pa)
	}

	return c.addCookie(req)
}

func (c *asConversation) preAuthenticate(req *messages.ASReq) (types.PAData, error) {
	if pa, ok, err := c.useSPAKE(req); ok || err != nil {
		return pa, err
	}

	return c.proveKey()
}

func (c *asConversation) addCookie(req *messages.ASReq) error {
	if c.krberr == nil || len(c.krberr.EData) == 0 {
		return nil
	}

	var hints types.PADataSequence

	if err := hints.Unmarshal(c.krberr.EData); err != nil {
		return krberror.Errorf(err, krberror.EncodingError, "error unmarshalling KRBError data")
	}

	// RFC9588 §3.2 (MUST / FULL): PA-FX-COOKIE is supported, with which the KDC keeps its state.
	// RFC6113 §5.2 (MUST / FULL): the cookie of the error is copied as it is to the next request. A long one has it sent
	// with TCP.
	for _, pa := range hints {
		if pa.PADataType == patype.PA_FX_COOKIE {
			req.PAData = append(req.PAData, pa)
		}
	}

	return nil
}

func (c *asConversation) preAuthKey() (types.EncryptionKey, int, error) {
	var (
		et   etype.EType
		err  error
		key  types.EncryptionKey
		kvno int
	)

	if c.krberr == nil {
		etn := c.cl.settings.preAuthEType.Load()
		if etn == 0 {
			// RFC6113 §2.3 (INFO / PARTIAL): the first of preferred_preauth_types is the guess when no earlier error is
			// known. The setting has pre-authentication types, but its number is used as an encryption type.
			etn = int32(c.cl.Config.LibDefaults.PreferredPreauthTypes[0]) //nolint:gosec // G115: an encryption type number.
		}

		if et, err = crypto.GetEType(etn); err != nil {
			return key, 0, krberror.Errorf(err, krberror.EncryptingError, "error getting etype for pre-auth encryption")
		}
	} else {
		if et, err = preAuthEType(c.krberr); err != nil {
			return key, 0, krberror.Errorf(err, krberror.EncryptingError, "error getting etype for pre-auth encryption")
		}

		c.cl.settings.preAuthEType.Store(et.GetETypeID())
	}

	// RFC3962 §8 (INFO / PARTIAL): the iterations for pre-authentication without asking the KDC are those of the last
	// login or the default. A site cannot configure them.
	if key, kvno, err = c.cl.Key(et, 0, c.krberr); err != nil {
		return key, 0, krberror.Errorf(err, krberror.EncryptingError, "error getting key from credentials")
	}

	return key, kvno, nil
}

func (c *asConversation) proveKey() (types.PAData, error) {
	key, kvno, err := c.preAuthKey()
	if err != nil {
		return types.PAData{}, err
	}

	// RFC6113 §2.3 (SHOULD / PARTIAL): only one mechanism is used: PKINIT for a client with a certificate, and
	// otherwise SPAKE if the KDC offers it. If not, it is the encrypted challenge with FAST or the encrypted timestamp
	// without it, whether or not the KDC offers that.
	// RFC6113 §3.1 (INFO / FULL): the client proves that it knows the reply key.
	if c.armor != nil {
		return c.armor.EncryptedChallenge(key)
	}

	// ASVS v5.0.0-16.5.3 (L2 / FULL): the login fails rather than use the weaker mechanism.
	if c.spake.withoutTimestamp {
		return types.PAData{}, ErrEncryptedTimestampDisabled
	}

	return encryptedTimestamp(key, kvno)
}

// ASVS v5.0.0-6.3.1 (L1 / PARTIAL): whoever records this timestamp can guess the password offline. SPAKE, which is used
// if the KDC offers it, and FASTArmor prevent that. Without the latter, the setting DisableEncryptedTimestamp of the
// realm has to rule the timestamp out, as nothing authenticates the offer.
func encryptedTimestamp(key types.EncryptionKey, kvno int) (types.PAData, error) {
	paTSb, err := types.GetPAEncTSEncAsnMarshalled()
	if err != nil {
		return types.PAData{}, krberror.Errorf(err, krberror.KRBMsgError, "error creating PAEncTSEnc for Pre-Authentication")
	}

	// RFC4120 §5.2.7.2 (INFO / FULL): the timestamp is encrypted with the key of the client and the key usage 1.
	// RFC4120 §8.1 (MUST / FULL): PA-ENC-TIMESTAMP is supported.
	paEncTS, err := crypto.GetEncryptedData(paTSb, key, keyusage.AS_REQ_PA_ENC_TIMESTAMP, kvno)
	if err != nil {
		return types.PAData{}, krberror.Errorf(err, krberror.EncryptingError, "error encrypting pre-authentication timestamp")
	}

	pb, err := paEncTS.Marshal()
	if err != nil {
		return types.PAData{}, krberror.Errorf(err, krberror.EncodingError, "error marshaling the PAEncTSEnc encrypted data")
	}

	// RFC8009 §8 (INFO / PARTIAL): a password should be protected from offline dictionary attacks with a Kerberos
	// extension or public keys. This timestamp allows them, and SPAKE and the encrypted challenge of FASTArmor don't.
	return types.PAData{PADataType: patype.PA_ENC_TIMESTAMP, PADataValue: pb}, nil
}

func preAuthEType(krberr *messages.KRBError) (etype.EType, error) {
	var pas types.PADataSequence

	if err := pas.Unmarshal(krberr.EData); err != nil {
		return nil, krberror.Errorf(err, krberror.EncodingError, "error unmarshalling KRBError data")
	}

	// RFC 4120 5.2.7.5 covers the preference order of ETYPE-INFO2 and ETYPE-INFO.
	var preferred, fallback []int32

	for _, pa := range pas {
		// RFC6113 §2.3 (MAY / FULL): all other padata is ignored.
		// RFC6113 §2.3 (MUST / FULL): padata that is ignored has no effect on the request. PA-FX-COOKIE, which must not
		// be ignored, is copied to it in addCookie.
		// RFC6113 §5.4.2 (MUST / FULL): the value of PA-FX-FAST is ignored.
		// RFC4556 §3.4 (MUST / FULL): the value of PA_PK_AS_REQ is ignored.
		switch pa.PADataType {
		case patype.PA_ETYPE_INFO2:
			info, err := pa.GetETypeInfo2()
			if err != nil {
				return nil, krberror.Errorf(err, krberror.EncodingError, "error unmarshalling ETYPE-INFO2 data")
			}

			for _, e := range info {
				preferred = append(preferred, e.EType)
			}
		case patype.PA_ETYPE_INFO:
			info, err := pa.GetETypeInfo()
			if err != nil {
				return nil, krberror.Errorf(err, krberror.EncodingError, "error unmarshalling ETYPE-INFO data")
			}

			for _, e := range info {
				fallback = append(fallback, e.EType)
			}
		}
	}

	// RFC6113 §2.1 (INFO / FULL): the client picks one of the keys that PA-ETYPE-INFO2 offers, the first it supports.
	// RFC4120 §5.2.7.5 (INFO / FULL): the types of ETYPE-INFO2 come before those of ETYPE-INFO.
	// RFC4120 §8.1 (MUST / FULL): ETYPE-INFO2 is supported.
	// RFC4120 §8.1 (SHOULD / FULL): ETYPE-INFO is supported.
	candidates := make([]int32, 0, len(preferred)+len(fallback))
	candidates = append(candidates, preferred...)
	candidates = append(candidates, fallback...)

	for _, id := range candidates {
		// ASVS v5.0.0-9.1.2 (L1 / PARTIAL): only a registered encryption type is used, but it comes from an
		// unauthenticated error and isn't compared to those in the configuration, so a forged error can choose a weaker
		// one. Rule types out with crypto.DeleteEType.
		if et, err := crypto.GetEType(id); err == nil {
			return et, nil
		}
	}

	return nil, krberror.NewErrorf(krberror.EncryptingError,
		"no encryption type offered by the KDC for pre-authentication is supported: %v", candidates)
}
