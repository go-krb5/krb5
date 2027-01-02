// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package messages

import (
	"time"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/asn1tools"
	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/iana/patype"
	"github.com/go-krb5/krb5/krberror"
	"github.com/go-krb5/krb5/types"
)

// KrbFastArmor identifies the armor key of a FAST request: https://www.rfc-editor.org/rfc/rfc6113#section-5.4.1
//
// RFC6113 §B (MUST / PARTIAL): the types of FAST and the encrypted challenge are in this file. Those of
// authentication sets don't exist.
type KrbFastArmor struct {
	ArmorType  int32  `asn1:"explicit,tag:0"`
	ArmorValue []byte `asn1:"explicit,tag:1"`
}

// KrbFastArmoredReq is the value of PA-FX-FAST in a request: https://www.rfc-editor.org/rfc/rfc6113#section-5.4.2
type KrbFastArmoredReq struct {
	Armor       KrbFastArmor        `asn1:"explicit,optional,tag:0"`
	ReqChecksum types.Checksum      `asn1:"explicit,tag:1"`
	EncFastReq  types.EncryptedData `asn1:"explicit,tag:2"`
}

// KrbFastReq is the encrypted part of KrbFastArmoredReq.
type KrbFastReq struct {
	FastOptions asn1.BitString
	PAData      types.PADataSequence
	ReqBody     KDCReqBody
}

type marshalKrbFastReq struct {
	FastOptions asn1.BitString       `asn1:"explicit,tag:0"`
	PAData      types.PADataSequence `asn1:"explicit,tag:1"`
	ReqBody     asn1.RawValue        `asn1:"explicit,tag:2"`
}

// KrbFastArmoredRep is the value of PA-FX-FAST in a reply: https://www.rfc-editor.org/rfc/rfc6113#section-5.4.3
type KrbFastArmoredRep struct {
	EncFastRep types.EncryptedData `asn1:"explicit,tag:0"`
}

// KrbFastResponse is the encrypted part of KrbFastArmoredRep.
type KrbFastResponse struct {
	PAData        types.PADataSequence `asn1:"explicit,tag:0"`
	StrengthenKey types.EncryptionKey  `asn1:"explicit,optional,tag:1"`
	Finished      KrbFastFinished      `asn1:"explicit,optional,tag:2"`
	Nonce         int                  `asn1:"explicit,tag:3"`
}

// KrbFastFinished is in the KrbFastResponse of a reply with a ticket.
type KrbFastFinished struct {
	Timestamp      time.Time           `asn1:"generalized,explicit,tag:0"`
	Usec           int                 `asn1:"explicit,tag:1"`
	CRealm         string              `asn1:"general,explicit,tag:2"`
	CName          types.PrincipalName `asn1:"explicit,tag:3"`
	TicketChecksum types.Checksum      `asn1:"explicit,tag:4"`
}

// Marshal the KrbFastArmoredReq as a PA-FX-FAST-REQUEST.
func (k *KrbFastArmoredReq) Marshal() ([]byte, error) {
	return marshalArmored(*k)
}

// Unmarshal a PA-FX-FAST-REQUEST into the KrbFastArmoredReq.
//
// ASVS v5.0.0-1.5.2 (L2 / FULL): the data is only decoded to this fixed type.
func (k *KrbFastArmoredReq) Unmarshal(b []byte) error {
	_, err := asn1.UnmarshalWithParams(b, k, paramsArmored)

	return err
}

// Marshal the KrbFastReq.
func (k *KrbFastReq) Marshal() ([]byte, error) {
	b, err := k.ReqBody.Marshal()
	if err != nil {
		return nil, err
	}

	return asn1tools.Marshal(marshalKrbFastReq{
		FastOptions: k.FastOptions,
		PAData:      k.PAData,
		ReqBody:     asn1.RawValue{Class: asn1.ClassContextSpecific, IsCompound: true, Tag: 2, Bytes: b},
	})
}

// Unmarshal bytes into the KrbFastReq.
//
// ASVS v5.0.0-1.5.2 (L2 / FULL): the data is only decoded to this fixed type.
func (k *KrbFastReq) Unmarshal(b []byte) error {
	var m marshalKrbFastReq

	if _, err := asn1.Unmarshal(b, &m, asn1.WithUnmarshalAllowTypeGeneralString(true)); err != nil {
		return err
	}

	k.FastOptions, k.PAData = m.FastOptions, m.PAData

	return k.ReqBody.Unmarshal(m.ReqBody.Bytes)
}

// Marshal the KrbFastArmoredRep as a PA-FX-FAST-REPLY.
func (k *KrbFastArmoredRep) Marshal() ([]byte, error) {
	return marshalArmored(*k)
}

// Unmarshal a PA-FX-FAST-REPLY into the KrbFastArmoredRep.
//
// ASVS v5.0.0-1.5.2 (L2 / FULL): the data is only decoded to this fixed type.
func (k *KrbFastArmoredRep) Unmarshal(b []byte) error {
	_, err := asn1.UnmarshalWithParams(b, k, paramsArmored)

	return err
}

// Marshal the KrbFastResponse.
func (k *KrbFastResponse) Marshal() ([]byte, error) {
	return asn1tools.Marshal(*k)
}

// Unmarshal bytes into the KrbFastResponse.
//
// ASVS v5.0.0-1.5.2 (L2 / FULL): the data is only decoded to this fixed type.
func (k *KrbFastResponse) Unmarshal(b []byte) error {
	_, err := asn1.Unmarshal(b, k, asn1.WithUnmarshalAllowTypeGeneralString(true))

	return err
}

func marshalArmored(v any) ([]byte, error) {
	b, err := asn1tools.Marshal(v)
	if err != nil {
		return nil, err
	}

	return asn1tools.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, IsCompound: true, Tag: 0, Bytes: b})
}

// FASTArmor protects the messages of one conversation with a KDC, which is FAST of RFC 6113 Section 5.4:
// https://www.rfc-editor.org/rfc/rfc6113#section-5.4
type FASTArmor struct {
	// Armor tells the KDC how to get the key. It is empty for the implicit armor of a TGS-REQ.
	Armor KrbFastArmor

	// Key encrypts what is protected.
	Key types.EncryptionKey

	// AcceptNonconforming accepts the reply to an encrypted challenge whose key the KDC hasn't strengthened, and a
	// challenge of the KDC that is encrypted with the key of the client's. Whoever records a reply of the former kind can
	// guess the password offline.
	AcceptNonconforming bool
}

// NewFASTArmor returns armor for an AS exchange with the KDC that tgt is for. The ticket and its session key belong to
// the client cname of crealm, which is usually the host.
//
// RFC6113 §5.4 (MUST / FULL): FAST is supported. Each armor has a new subkey and so a new key, and is for one
// conversation.
func NewFASTArmor(tgt Ticket, sessionKey types.EncryptionKey, crealm string, cname types.PrincipalName) (FASTArmor, error) {
	et, err := crypto.GetEType(sessionKey.KeyType)
	if err != nil {
		return FASTArmor{}, krberror.Errorf(err, krberror.EncryptingError, "error getting etype of the armor")
	}

	auth, err := types.NewAuthenticator(crealm, cname)
	if err != nil {
		return FASTArmor{}, krberror.Errorf(err, krberror.KRBMsgError, "error generating the authenticator of the armor")
	}

	// RFC6113 §5.4.1.1 (MUST / FULL): the AP-REQ has a subkey. That the ticket is for the ticket granting service of the
	// target realm is up to the caller, which the client does.
	// RFC6113 §5.4.1.1 (MAY / NONE): the authenticator has no AD-fx-fast-armor, and a ticket with it isn't treated in
	// another way.
	if auth.SubKey, err = types.GenerateEncryptionKey(et); err != nil {
		return FASTArmor{}, krberror.Errorf(err, krberror.EncryptingError, "error generating the subkey of the armor")
	}

	req, err := NewAPReq(tgt, sessionKey, auth)
	if err != nil {
		return FASTArmor{}, err
	}

	b, err := req.Marshal()
	if err != nil {
		return FASTArmor{}, krberror.Errorf(err, krberror.EncodingError, "error marshaling the AP_REQ of the armor")
	}

	key, err := fastArmorKey(auth.SubKey, sessionKey)
	if err != nil {
		return FASTArmor{}, err
	}

	// RFC6113 §5.4.1 (MUST / FULL): this is the armor FX_FAST_ARMOR_AP_REQUEST. It always authenticates the KDC, as only
	// that and the host have the session key, so there is no state to keep for it.
	// RFC6113 §7.2 (INFO / FULL): the only armor type is FX_FAST_ARMOR_AP_REQUEST.
	return FASTArmor{Armor: KrbFastArmor{ArmorType: FXFastArmorAPRequest, ArmorValue: b}, Key: key}, nil
}

func fastArmorKey(subkey, sessionKey types.EncryptionKey) (types.EncryptionKey, error) {
	// RFC6113 §5.4.1.1 (MUST / FULL): the armor key is made from the subkey and the session key, so that both the client
	// and the KDC contribute to it.
	key, err := crypto.CombineKeys(subkey, sessionKey, pepperSubkeyArmor, pepperTicketArmor)
	if err != nil {
		return key, krberror.Errorf(err, krberror.EncryptingError, "error deriving the armor key")
	}

	return key, nil
}

func (f FASTArmor) protect(req KDCReqFields, outer []byte) (types.PAData, error) {
	et, err := crypto.GetEType(f.Key.KeyType)
	if err != nil {
		return types.PAData{}, krberror.Errorf(err, krberror.EncryptingError, "error getting etype of the armor key")
	}

	// RFC6113 §5.4.2 (MUST / FULL): all padata of the request is moved into the encrypted part, and the outer request is
	// bound to it with a keyed checksum of the type for the armor key.
	// RFC6113 §7.3 (INFO / NONE): no option is ever set, so the KDC isn't asked to hide the names of the client.
	inner := KrbFastReq{FastOptions: types.NewKrbFlags(), PAData: req.PAData, ReqBody: req.ReqBody}

	b, err := inner.Marshal()
	if err != nil {
		return types.PAData{}, krberror.Errorf(err, krberror.EncodingError, "error marshaling the FAST request")
	}

	// ASVS v5.0.0-4.1.5 (L3 / FULL): the whole request is encrypted and its integrity is protected.
	ed, err := crypto.GetEncryptedData(b, f.Key, keyusage.KEY_USAGE_FAST_ENC, 0)
	if err != nil {
		return types.PAData{}, krberror.Errorf(err, krberror.EncryptingError, "error encrypting the FAST request")
	}

	cs, err := et.GetChecksumHash(f.Key.KeyValue, outer, keyusage.KEY_USAGE_FAST_REQ_CHKSUM)
	if err != nil {
		return types.PAData{}, krberror.Errorf(err, krberror.ChksumError, "error making the checksum of the FAST request")
	}

	armored := KrbFastArmoredReq{
		Armor:       f.Armor,
		ReqChecksum: types.Checksum{CksumType: et.GetHashID(), Checksum: cs},
		EncFastReq:  ed,
	}

	if b, err = armored.Marshal(); err != nil {
		return types.PAData{}, krberror.Errorf(err, krberror.EncodingError, "error marshaling PA-FX-FAST")
	}

	return types.PAData{PADataType: patype.PA_FX_FAST, PADataValue: b}, nil
}

// Armor returns the request to send in place of this one, which has it in PA-FX-FAST.
func (k *ASReq) Armor(f FASTArmor) (ASReq, error) {
	b, err := k.ReqBody.Marshal()
	if err != nil {
		return ASReq{}, krberror.Errorf(err, krberror.EncodingError, "error marshaling AS_REQ body")
	}

	pa, err := f.protect(k.KDCReqFields, b)
	if err != nil {
		return ASReq{}, err
	}

	outer := *k
	// RFC6113 §5.4.2 (SHOULD / FULL): the outer body is filled in, with the same as the inner one.
	// RFC6113 §5.4.5 (MAY / FULL): the outer request has no padata other than PA-FX-FAST.
	outer.PAData = types.PADataSequence{pa}

	return outer, nil
}

// Armor returns the request to send in place of this one, which has its padata and body in PA-FX-FAST. It also returns the
// armor for the reply, and the subkey that the KDC encrypts the reply with rather than the session key.
func (k *TGSReq) Armor(sessionKey types.EncryptionKey) (sent TGSReq, f FASTArmor, subkey types.EncryptionKey, err error) {
	ap, auth, err := k.authenticator(sessionKey)
	if err != nil {
		return sent, f, subkey, err
	}

	et, err := crypto.GetEType(sessionKey.KeyType)
	if err != nil {
		return sent, f, subkey, krberror.Errorf(err, krberror.EncryptingError, "error getting etype of the armor")
	}

	// RFC6113 §5.4.2 (MUST / FULL): the authenticator has a subkey, which the armor key is made from.
	// RFC4120 §3.3.1 (INFO / FULL): with FAST the authenticator has a subkey, so the reply is encrypted with that.
	if subkey, err = types.GenerateEncryptionKey(et); err != nil {
		return sent, f, subkey, krberror.Errorf(err, krberror.EncryptingError, "error generating the subkey of the armor")
	}

	auth.SubKey = subkey

	if ap, err = newAPReqPATGSReq(ap.Ticket, sessionKey, auth); err != nil {
		return sent, f, subkey, err
	}

	b, err := ap.Marshal()
	if err != nil {
		return sent, f, subkey, krberror.Errorf(err, krberror.EncodingError, "error marshaling the AP_REQ of the armor")
	}

	// RFC6113 §5.4.2 (SHOULD / FULL): the armor of a TGS request is implicit, so the field for it is left out.
	if f.Key, err = fastArmorKey(subkey, sessionKey); err != nil {
		return sent, f, subkey, err
	}

	inner := *k
	if inner.PAData, err = k.innerPAData(subkey); err != nil {
		return sent, f, subkey, err
	}

	// RFC6113 §5.4.2 (MUST / FULL): the checksum of a TGS request is over the AP-REQ, which has one of the body.
	pa, err := f.protect(inner.KDCReqFields, b)
	if err != nil {
		return sent, f, subkey, err
	}

	// RFC6113 §5.4.5 (SHOULD / FULL): the outer TGS request has PA-TGS-REQ and PA-FX-FAST, and nothing else.
	sent = *k
	sent.PAData = types.PADataSequence{{PADataType: patype.PA_TGS_REQ, PADataValue: b}, pa}

	return sent, f, subkey, nil
}

func (k *TGSReq) authenticator(sessionKey types.EncryptionKey) (ap APReq, auth types.Authenticator, err error) {
	if err = ap.Unmarshal(findPAData(k.PAData, patype.PA_TGS_REQ)); err != nil {
		return ap, auth, krberror.Errorf(err, krberror.EncodingError, "error unmarshalling PA-TGS-REQ")
	}

	b, err := crypto.DecryptEncPart(ap.EncryptedAuthenticator, sessionKey, keyusage.TGS_REQ_PA_TGS_REQ_AP_REQ_AUTHENTICATOR)
	if err != nil {
		return ap, auth, krberror.Errorf(err, krberror.DecryptingError, "error decrypting the authenticator of PA-TGS-REQ")
	}

	if err = auth.Unmarshal(b); err != nil {
		return ap, auth, krberror.Errorf(err, krberror.EncodingError, "error unmarshalling the authenticator of PA-TGS-REQ")
	}

	return ap, auth, nil
}

func (k *TGSReq) innerPAData(subkey types.EncryptionKey) (types.PADataSequence, error) {
	inner := types.PADataSequence{}

	for _, pa := range k.PAData {
		switch pa.PADataType {
		case patype.PA_TGS_REQ:
			continue
		case patype.PA_FOR_X509_USER:
			var p PAS4UX509User

			if err := p.Unmarshal(pa.PADataValue); err != nil {
				return nil, krberror.Errorf(err, krberror.EncodingError, "error unmarshalling PA-S4U-X509-USER")
			}

			// MS-SFU §2.2.2 (INFO / FULL): the checksum has the subkey of the authenticator when there is one.
			cs, err := s4uUserIDChecksum(p.UserID, subkey, keyusage.PA_S4U_X509_USER_REQUEST)
			if err != nil {
				return nil, err
			}

			p.Cksum = cs

			if pa, err = p.PAData(); err != nil {
				return nil, krberror.Errorf(err, krberror.EncodingError, "error marshaling PA-S4U-X509-USER")
			}
		}

		inner = append(inner, pa)
	}

	return inner, nil
}

// Response returns what is protected in the padata of a reply to the request with the nonce. It is ErrNoFAST if the
// reply isn't protected.
func (f FASTArmor) Response(pas types.PADataSequence, nonce int) (KrbFastResponse, error) {
	var (
		rep  KrbFastArmoredRep
		resp KrbFastResponse
	)

	b := findPAData(pas, patype.PA_FX_FAST)
	if len(b) == 0 {
		return resp, ErrNoFAST
	}

	if err := rep.Unmarshal(b); err != nil {
		return resp, krberror.Errorf(err, krberror.EncodingError, "error unmarshalling PA-FX-FAST")
	}

	// ASVS v5.0.0-9.1.1 (L1 / FULL): only the KDC and this client have the armor key that the response has to be
	// encrypted with.
	// ASVS v5.0.0-11.3.3 (L2 / FULL): the integrity of the response is verified before it is decoded.
	b, err := crypto.DecryptEncPart(rep.EncFastRep, f.Key, keyusage.KEY_USAGE_FAST_REP)
	if err != nil {
		return resp, krberror.Errorf(err, krberror.DecryptingError, "error decrypting the FAST response")
	}

	if err = resp.Unmarshal(b); err != nil {
		return resp, krberror.Errorf(err, krberror.EncodingError, "error unmarshalling the FAST response")
	}

	// RFC6113 §5.4.3 (MUST / FULL): the response is refused if its nonce isn't that of the request.
	// ASVS v5.0.0-2.2.3 (L2 / FULL): the response has to be for this request, so an old one cannot be replayed.
	if resp.Nonce != nonce {
		return KrbFastResponse{}, krberror.NewErrorf(krberror.KRBMsgError, "possible replay attack, nonce in the FAST response does not match that in the request")
	}

	return resp, nil
}

// Error returns the protected error in a KRB-ERROR that answers the request with the nonce. Its e-data has the protected
// padata. It is ErrNoFAST if the error isn't protected.
func (f FASTArmor) Error(e KRBError, nonce int) (KRBError, error) {
	var (
		pas   types.PADataSequence
		inner KRBError
	)

	// The e-data of an error that isn't protected can be of another type, or missing.
	//
	// RFC6113 §5.4.4 (SHOULD / PARTIAL): an error without FAST is taken as the KDC not accepting the armor. There is no
	// other armor to try.
	if len(e.EData) == 0 || pas.Unmarshal(e.EData) != nil {
		return inner, ErrNoFAST
	}

	resp, err := f.Response(pas, nonce)
	if err != nil {
		return inner, err
	}

	// RFC6113 §5.4.4 (MUST / FULL): the outer error and its padata are ignored. The error is the one in PA-FX-ERROR,
	// together with the padata of the FAST response.
	if err = inner.Unmarshal(findPAData(resp.PAData, patype.PA_FX_ERROR)); err != nil {
		return KRBError{}, krberror.Errorf(err, krberror.EncodingError, "error unmarshalling PA-FX-ERROR")
	}

	if inner.EData, err = asn1tools.Marshal(resp.PAData); err != nil {
		return KRBError{}, krberror.Errorf(err, krberror.EncodingError, "error marshaling the padata of the FAST response")
	}

	return inner, nil
}

// EncryptedChallenge returns the padata that proves to the KDC that the client has its long-term key, in place of an
// encrypted timestamp: https://www.rfc-editor.org/rfc/rfc6113#section-5.4.6
//
// RFC6113 §5.4 (MUST / FULL): the encrypted challenge needs the armor, so it isn't used outside of FAST.
func (f FASTArmor) EncryptedChallenge(longTermKey types.EncryptionKey) (types.PAData, error) {
	key, err := crypto.CombineKeys(f.Key, longTermKey, pepperClientChallenge, pepperChallengeLongTerm)
	if err != nil {
		return types.PAData{}, krberror.Errorf(err, krberror.EncryptingError, "error deriving the challenge key")
	}

	// RFC6113 §5.4.6 (MAY / FULL): the time is that of the local clock, so that nobody can have the client authenticate
	// for a time in the future.
	ts, err := types.GetPAEncTSEncAsnMarshalled()
	if err != nil {
		return types.PAData{}, krberror.Errorf(err, krberror.KRBMsgError, "error creating the encrypted challenge")
	}

	// RFC6113 §5.4.6 (MUST / FULL): the encrypted challenge is supported.
	ed, err := crypto.GetEncryptedData(ts, key, keyusage.KEY_USAGE_ENC_CHALLENGE_CLIENT, 0)
	if err != nil {
		return types.PAData{}, krberror.Errorf(err, krberror.EncryptingError, "error encrypting the encrypted challenge")
	}

	b, err := ed.Marshal()
	if err != nil {
		return types.PAData{}, krberror.Errorf(err, krberror.EncodingError, "error marshaling the encrypted challenge")
	}

	return types.PAData{PADataType: patype.PA_ENCRYPTED_CHALLENGE, PADataValue: b}, nil
}

type fastReply struct {
	armor      FASTArmor
	strengthen types.EncryptionKey

	// The request as it was sent, which the KDC makes its checksum over.
	sent ASReq
}

func (r *fastReply) replyKey(key types.EncryptionKey) (types.EncryptionKey, error) {
	if r == nil || len(r.strengthen.KeyValue) == 0 {
		return key, nil
	}

	// RFC6113 §3.2 (MUST / FULL): the reply key is strengthened with the key that the KDC sends protected by the armor.
	key, err := crypto.CombineKeys(r.strengthen, key, pepperStrengthenKey, pepperReplyKey)
	if err != nil {
		return key, krberror.Errorf(err, krberror.DecryptingError, "error strengthening the reply key")
	}

	return key, nil
}

func (r *fastReply) verifyChallenge(pas types.PADataSequence, longTermKey types.EncryptionKey) error {
	if r == nil {
		return krberror.NewErrorf(krberror.KRBMsgError, "the reply to the encrypted challenge is not protected with FAST")
	}

	// RFC6113 §5.4.6 (MUST / FULL): the KDC has to strengthen the reply key. Without that, whoever records the reply can
	// guess the password offline, so it is only accepted with a setting.
	if len(r.strengthen.KeyValue) == 0 && !r.armor.AcceptNonconforming {
		return ErrUnstrengthenedKey
	}

	var (
		ed types.EncryptedData
		ts types.PAEncTSEnc
	)

	if err := ed.Unmarshal(findPAData(pas, patype.PA_ENCRYPTED_CHALLENGE)); err != nil {
		return krberror.Errorf(err, krberror.EncodingError, "the KDC did not return an encrypted challenge that can be read")
	}

	// RFC6113 §5.4.6 (MUST / FULL): the reply is refused if the timestamp of the KDC is missing or doesn't decrypt.
	// RFC6113 §5.4.6 (MAY / PARTIAL): the timestamp of the KDC isn't compared to the local clock. The time of
	// authentication in the reply is.
	// RFC6113 §3.4 (INFO / FULL): the encrypted challenge of the KDC shows that it knows the key of the client.
	b, err := r.decryptChallenge(ed, longTermKey, pepperKDCChallenge)
	if err != nil && r.armor.AcceptNonconforming {
		b, err = r.decryptChallenge(ed, longTermKey, pepperClientChallenge)
	}

	if err != nil {
		return krberror.Errorf(err, krberror.DecryptingError, "error decrypting the encrypted challenge of the KDC")
	}

	if err = ts.Unmarshal(b); err != nil {
		return krberror.Errorf(err, krberror.EncodingError, "error unmarshalling the encrypted challenge of the KDC")
	}

	return nil
}

func (r *fastReply) decryptChallenge(ed types.EncryptedData, longTermKey types.EncryptionKey, pepper string) ([]byte, error) {
	key, err := crypto.CombineKeys(r.armor.Key, longTermKey, pepper, pepperChallengeLongTerm)
	if err != nil {
		return nil, err
	}

	// The key usage is never that of the client, so its own challenge can't be sent back to it.
	return crypto.DecryptEncPart(ed, key, keyusage.KEY_USAGE_ENC_CHALLENGE_KDC)
}

// Unarmor verifies the FAST response in the reply to sent, which ASReq.Armor returned, and replaces the padata of the
// reply with what was protected. Call Verify after it, with the request before it was armored. It is ErrNoFAST if the
// reply isn't protected.
func (k *ASRep) Unarmor(f FASTArmor, sent ASReq) error {
	resp, err := k.unarmor(f, sent.ReqBody.Nonce)
	if err != nil {
		return err
	}

	k.fast = &fastReply{armor: f, strengthen: resp.StrengthenKey, sent: sent}

	return nil
}

// Unarmor verifies the FAST response in the reply to sent, which TGSReq.Armor returned, and replaces the padata of the
// reply with what was protected. Call DecryptEncPartWithSubkey after it. It is ErrNoFAST if the reply isn't protected.
func (k *TGSRep) Unarmor(f FASTArmor, sent TGSReq) error {
	resp, err := k.unarmor(f, sent.ReqBody.Nonce)
	if err != nil {
		return err
	}

	// RFC6113 §5.4.3 (MUST / FULL): a TGS reply without a key to strengthen the reply key is refused. With it, the reply
	// can't be read once its PA-FX-FAST was removed, so nobody can make a KDC look as if it had no FAST.
	if len(resp.StrengthenKey.KeyValue) == 0 {
		return krberror.NewErrorf(krberror.KRBMsgError, "the FAST response to a TGS_REQ has no key to strengthen the reply key with")
	}

	k.fast = &fastReply{armor: f, strengthen: resp.StrengthenKey}

	return nil
}

func (k *KDCRepFields) unarmor(f FASTArmor, nonce int) (KrbFastResponse, error) {
	// RFC6113 §5.4.3 (MUST / FULL): a reply without FAST is refused. The client has no setting to accept it.
	resp, err := f.Response(k.PAData, nonce)
	if err != nil {
		return resp, err
	}

	et, err := crypto.GetEType(f.Key.KeyType)
	if err != nil {
		return resp, krberror.Errorf(err, krberror.DecryptingError, "error getting etype of the armor key")
	}

	b, err := k.Ticket.Marshal()
	if err != nil {
		return resp, krberror.Errorf(err, krberror.EncodingError, "error marshaling the ticket to verify its checksum")
	}

	// RFC6113 §5.4.3 (INFO / FULL): a reply with a ticket has to have the checksum of the ticket, made with the armor
	// key.
	// RFC3961 §4 (INFO / FULL): the checksum type has to be the one that is associated with the key.
	// ASVS v5.0.0-9.1.1 (L1 / FULL): the ticket isn't protected by the encrypted part of the reply, so a change to it is
	// only detected here.
	cs := resp.Finished.TicketChecksum
	if cs.CksumType != et.GetHashID() || !et.VerifyChecksum(f.Key.KeyValue, b, cs.Checksum, keyusage.KEY_USAGE_FAST_FINISHED) {
		return resp, krberror.NewErrorf(krberror.ChksumError, "the checksum of the ticket in the FAST response is missing or invalid")
	}

	// RFC6113 §5.4.3 (INFO / FULL): the client is the one that the FAST response names. The name outside is ignored, as
	// anyone can change it. Heimdal 7 leaves it empty.
	// ASVS v5.0.0-9.1.1 (L1 / FULL): with FAST the name of the client in the reply is protected.
	k.CName, k.CRealm = resp.Finished.CName, resp.Finished.CRealm

	// RFC6113 §5.4.3 (MUST / NONE): the time of the KDC in the response isn't used for the ticket. The local clock is,
	// which may only differ by the clock skew.
	// RFC6113 §5.4.3 (MAY / NONE): there is no setting to use other mechanisms without FAST, and the time in the
	// response isn't used.
	// RFC6113 §5.4.5 (MUST / FULL): the padata outside of PA-FX-FAST is ignored.
	k.PAData = resp.PAData

	return resp, nil
}

func findPAData(pas types.PADataSequence, paType int32) []byte {
	for _, pa := range pas {
		if pa.PADataType == paType {
			return pa.PADataValue
		}
	}

	return nil
}
