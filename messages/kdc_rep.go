// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package messages

// Reference: https://www.ietf.org/rfc/rfc4120.txt
// Section: 5.4.2.

import (
	"fmt"
	"slices"
	"time"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/asn1tools"
	"github.com/go-krb5/krb5/config"
	"github.com/go-krb5/krb5/credentials"
	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/iana/asn1apptag"
	"github.com/go-krb5/krb5/iana/flags"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/iana/msgtype"
	"github.com/go-krb5/krb5/iana/patype"
	"github.com/go-krb5/krb5/krberror"
	"github.com/go-krb5/krb5/types"
)

type marshalKDCRep struct {
	PVNO    int                  `asn1:"explicit,tag:0"`
	MsgType int                  `asn1:"explicit,tag:1"`
	PAData  types.PADataSequence `asn1:"explicit,optional,tag:2"`
	CRealm  string               `asn1:"general,explicit,tag:3"`
	CName   types.PrincipalName  `asn1:"explicit,tag:4"`
	// Ticket needs to be a raw value as it is wrapped in an APPLICATION tag.
	Ticket  asn1.RawValue       `asn1:"explicit,tag:5"`
	EncPart types.EncryptedData `asn1:"explicit,tag:6"`
}

// KDCRepFields represents the KRB_KDC_REP fields.
type KDCRepFields struct {
	PVNO             int
	MsgType          int
	PAData           []types.PAData
	CRealm           string
	CName            types.PrincipalName
	Ticket           Ticket
	EncPart          types.EncryptedData
	DecryptedEncPart EncKDCRepPart
}

// ASRep implements RFC 4120 KRB_AS_REP: https://tools.ietf.org/html/rfc4120#section-5.4.2.
type ASRep struct {
	KDCRepFields
}

// TGSRep implements RFC 4120 KRB_TGS_REP: https://tools.ietf.org/html/rfc4120#section-5.4.2.
type TGSRep struct {
	KDCRepFields
}

// EncKDCRepPart is the encrypted part of KRB_KDC_REP.
type EncKDCRepPart struct {
	Key           types.EncryptionKey  `asn1:"explicit,tag:0"`
	LastReqs      []LastReq            `asn1:"explicit,tag:1"`
	Nonce         int                  `asn1:"explicit,tag:2"`
	KeyExpiration time.Time            `asn1:"generalized,explicit,optional,tag:3"`
	Flags         asn1.BitString       `asn1:"explicit,tag:4"`
	AuthTime      time.Time            `asn1:"generalized,explicit,tag:5"`
	StartTime     time.Time            `asn1:"generalized,explicit,optional,tag:6"`
	EndTime       time.Time            `asn1:"generalized,explicit,tag:7"`
	RenewTill     time.Time            `asn1:"generalized,explicit,optional,tag:8"`
	SRealm        string               `asn1:"general,explicit,tag:9"`
	SName         types.PrincipalName  `asn1:"explicit,tag:10"`
	CAddr         []types.HostAddress  `asn1:"explicit,optional,tag:11"`
	EncPAData     types.PADataSequence `asn1:"explicit,optional,tag:12"`
}

// LastReq part of KRB_KDC_REP.
type LastReq struct {
	LRType  int32     `asn1:"explicit,tag:0"`
	LRValue time.Time `asn1:"generalized,explicit,tag:1"`
}

// Unmarshal bytes b into the ASRep struct.
//
// ASVS v5.0.0-1.5.2: Untrusted data is only decoded to this fixed type.
func (k *ASRep) Unmarshal(b []byte) error {
	var m marshalKDCRep

	_, err := asn1.UnmarshalWithParams(b, &m, fmt.Sprintf("application,explicit,tag:%v", asn1apptag.ASREP))
	if err != nil {
		return processUnmarshalReplyError(b, err)
	}

	// ASVS v5.0.0-9.2.2: A message of another type is refused.
	if m.MsgType != msgtype.KRB_AS_REP {
		return krberror.NewErrorf(krberror.KRBMsgError, "message ID does not indicate an AS_REP. Expected: %v; Actual: %v", msgtype.KRB_AS_REP, m.MsgType)
	}
	// Process the raw ticket within.
	tkt, err := unmarshalTicket(m.Ticket.Bytes)
	if err != nil {
		return krberror.Errorf(err, krberror.EncodingError, "error unmarshalling Ticket within AS_REP")
	}

	k.KDCRepFields = KDCRepFields{
		PVNO:    m.PVNO,
		MsgType: m.MsgType,
		PAData:  m.PAData,
		CRealm:  m.CRealm,
		CName:   m.CName,
		Ticket:  tkt,
		EncPart: m.EncPart,
	}

	return nil
}

// Marshal ASRep struct.
func (k *ASRep) Marshal() ([]byte, error) {
	m := marshalKDCRep{
		PVNO:    k.PVNO,
		MsgType: k.MsgType,
		PAData:  omitEmpty(k.PAData),
		CRealm:  k.CRealm,
		CName:   k.CName,
		EncPart: k.EncPart,
	}

	b, err := k.Ticket.Marshal()
	if err != nil {
		return []byte{}, err
	}

	m.Ticket = asn1.RawValue{
		Class:      asn1.ClassContextSpecific,
		IsCompound: true,
		Tag:        5,
		Bytes:      b,
	}

	mk, err := asn1tools.Marshal(m)
	if err != nil {
		return mk, krberror.Errorf(err, krberror.EncodingError, "error marshaling AS_REP")
	}

	mk = asn1tools.AddASNAppTag(mk, asn1apptag.ASREP)

	return mk, nil
}

// Unmarshal bytes b into the TGSRep struct.
//
// ASVS v5.0.0-1.5.2: Untrusted data is only decoded to this fixed type.
func (k *TGSRep) Unmarshal(b []byte) error {
	var m marshalKDCRep

	_, err := asn1.UnmarshalWithParams(b, &m, fmt.Sprintf("application,explicit,tag:%v", asn1apptag.TGSREP))
	if err != nil {
		return processUnmarshalReplyError(b, err)
	}

	// ASVS v5.0.0-9.2.2: A message of another type is refused.
	if m.MsgType != msgtype.KRB_TGS_REP {
		return krberror.NewErrorf(krberror.KRBMsgError, "message ID does not indicate an TGS_REP. Expected: %v; Actual: %v", msgtype.KRB_TGS_REP, m.MsgType)
	}
	// Process the raw ticket within.
	tkt, err := unmarshalTicket(m.Ticket.Bytes)
	if err != nil {
		return krberror.Errorf(err, krberror.EncodingError, "error unmarshalling Ticket within TGS_REP")
	}

	k.KDCRepFields = KDCRepFields{
		PVNO:    m.PVNO,
		MsgType: m.MsgType,
		PAData:  m.PAData,
		CRealm:  m.CRealm,
		CName:   m.CName,
		Ticket:  tkt,
		EncPart: m.EncPart,
	}

	return nil
}

// Marshal TGSRep struct.
func (k *TGSRep) Marshal() ([]byte, error) {
	m := marshalKDCRep{
		PVNO:    k.PVNO,
		MsgType: k.MsgType,
		PAData:  omitEmpty(k.PAData),
		CRealm:  k.CRealm,
		CName:   k.CName,
		EncPart: k.EncPart,
	}

	b, err := k.Ticket.Marshal()
	if err != nil {
		return []byte{}, err
	}

	m.Ticket = asn1.RawValue{
		Class:      asn1.ClassContextSpecific,
		IsCompound: true,
		Tag:        5,
		Bytes:      b,
	}

	mk, err := asn1tools.Marshal(m)
	if err != nil {
		return mk, krberror.Errorf(err, krberror.EncodingError, "error marshaling TGS_REP")
	}

	mk = asn1tools.AddASNAppTag(mk, asn1apptag.TGSREP)

	return mk, nil
}

// Unmarshal bytes b into encrypted part of KRB_KDC_REP.
//
// ASVS v5.0.0-1.5.2: Untrusted data is only decoded to this fixed type.
func (e *EncKDCRepPart) Unmarshal(b []byte) error {
	_, err := asn1.UnmarshalWithParams(b, e, fmt.Sprintf("application,explicit,tag:%v", asn1apptag.EncASRepPart))
	if err != nil {
		// Try using tag 26
		// Ref: RFC 4120 - mentions that some implementations use application tag number 26 whether or not the reply is
		// a AS-REP or a TGS-REP.
		_, err = asn1.UnmarshalWithParams(b, e, fmt.Sprintf("application,explicit,tag:%v", asn1apptag.EncTGSRepPart))
		if err != nil {
			return krberror.Errorf(err, krberror.EncodingError, "error unmarshalling encrypted part within KDC_REP")
		}
	}

	return nil
}

// Marshal encrypted part of KRB_AS_REP. Use MarshalTGSRepPart for that of a KRB_TGS_REP, which has another tag.
func (e *EncKDCRepPart) Marshal() ([]byte, error) {
	return e.marshal(asn1apptag.EncASRepPart)
}

// MarshalTGSRepPart marshals the encrypted part of KRB_TGS_REP, which RFC 4120 Section 5.4.2 gives the application tag 26
// where that of a KRB_AS_REP has 25: https://www.rfc-editor.org/rfc/rfc4120#section-5.4.2
func (e *EncKDCRepPart) MarshalTGSRepPart() ([]byte, error) {
	return e.marshal(asn1apptag.EncTGSRepPart)
}

func (e *EncKDCRepPart) marshal(tag int) ([]byte, error) {
	b, err := asn1tools.Marshal(*e)
	if err != nil {
		return b, krberror.Errorf(err, krberror.EncodingError, "marshaling error of KDC_REP encpart")
	}

	return asn1tools.AddASNAppTag(b, tag), nil
}

// DecryptEncPart decrypts the encrypted part of an AS_REP.
func (k *ASRep) DecryptEncPart(c *credentials.Credentials) (types.EncryptionKey, error) {
	var (
		key types.EncryptionKey
		err error
	)

	if c.HasKeytab() {
		// The KDC may have canonicalized the name, but only the key of the principal that logs in proves anything. The keytab
		// can have those of others, which must not be able to answer for it.
		//
		// ASVS v5.0.0-9.1.3: The key is the one of the principal that logs in, whatever name the reply has.
		key, _, err = c.Keytab().GetEncryptionKey(c.CName(), c.Realm(), k.EncPart.KVNO, k.EncPart.EType)
		if err != nil {
			return key, krberror.Errorf(err, krberror.DecryptingError, "error decrypting AS_REP encrypted part")
		}
	}

	if !c.HasKeytab() && c.HasPassword() {
		// MISS ASVS v5.0.0-11.4.4: The stretching parameters are taken from the padata of the reply before it is
		// verified. The encryption types limit them, but to less than what ASVS has as the minimum.
		key, _, err = crypto.GetKeyFromPassword(c.Password(), k.CName, k.CRealm, k.EncPart.EType, k.PAData)
		if err != nil {
			return key, krberror.Errorf(err, krberror.DecryptingError, "error decrypting AS_REP encrypted part")
		}

		// The key is of another type if the hints have no entry for that of the reply, which says what the reply is
		// encrypted with: https://www.rfc-editor.org/rfc/rfc4120#section-5.2.9
		//
		// ASVS v5.0.0-9.1.2: A key is only used with its own algorithm.
		if key.KeyType != k.EncPart.EType {
			return key, krberror.NewErrorf(krberror.DecryptingError, "the reply is encrypted with encryption type %d, but the KDC only gave what is needed for a key of type %d", k.EncPart.EType, key.KeyType)
		}
	}

	if !c.HasKeytab() && !c.HasPassword() {
		return key, krberror.NewErrorf(krberror.DecryptingError, "no secret available in credentials to perform decryption of AS_REP encrypted part")
	}

	// ASVS v5.0.0-9.1.1, v5.0.0-11.3.3: The integrity of the reply is verified before its contents are used. This also
	// shows that the KDC knows the key.
	b, err := crypto.DecryptEncPart(k.EncPart, key, keyusage.AS_REP_ENCPART)
	if err != nil {
		return key, krberror.Errorf(err, krberror.DecryptingError, "error decrypting AS_REP encrypted part")
	}

	var denc EncKDCRepPart

	err = denc.Unmarshal(b)
	if err != nil {
		return key, krberror.Errorf(err, krberror.EncodingError, "error unmarshalling decrypted encpart of AS_REP")
	}

	k.DecryptedEncPart = denc

	return key, nil
}

// Verify checks the validity of AS_REP message.
func (k *ASRep) Verify(cfg *config.Config, creds *credentials.Credentials, asReq ASReq) (bool, error) {
	if err := k.verifyClient(asReq); err != nil {
		return false, err
	}

	key, err := k.DecryptEncPart(creds)
	if err != nil {
		return false, krberror.Errorf(err, krberror.DecryptingError, "error decrypting EncPart of AS_REP")
	}

	// ASVS v5.0.0-2.2.3: The reply has to be for this request, so an old one cannot be replayed.
	if k.DecryptedEncPart.Nonce != asReq.ReqBody.Nonce {
		return false, krberror.NewErrorf(krberror.KRBMsgError, "possible replay attack, nonce in response does not match that in request")
	}

	if err = k.verifyServer(asReq); err != nil {
		return false, err
	}

	if len(asReq.ReqBody.Addresses) > 0 {
		// ASVS v5.0.0-2.2.3: The addresses of the ticket have to be those that were asked for.
		if !types.HostAddressesEqual(k.DecryptedEncPart.CAddr, asReq.ReqBody.Addresses) {
			return false, krberror.NewErrorf(krberror.KRBMsgError, "addresses listed in the AS_REP does not match those listed in the AS_REQ")
		}
	}

	t := time.Now().UTC()
	// ASVS v5.0.0-9.2.1: The reply has to be recent.
	if t.Sub(k.DecryptedEncPart.AuthTime) > cfg.LibDefaults.Clockskew || k.DecryptedEncPart.AuthTime.Sub(t) > cfg.LibDefaults.Clockskew {
		return false, krberror.NewErrorf(krberror.KRBMsgError, "clock skew with KDC too large. Greater than %v seconds", cfg.LibDefaults.Clockskew.Seconds())
	}

	if asReq.PAData.Contains(patype.PA_REQ_ENC_PA_REP) && types.IsFlagSet(&k.DecryptedEncPart.Flags, flags.EncPARep) {
		// ASVS v5.0.0-4.1.5: A change to the request on its way to the KDC is detected, when the KDC supports this.
		if err = k.verifyRequestChecksum(asReq, key); err != nil {
			return false, err
		}
	}

	return true, nil
}

// verifyClient checks the client the reply names against the one that asked.
//
// RFC 4120 Section 3.1.5 has the two match. RFC 6806 Section 6 changes that for a request with the canonicalize option,
// where "the KDC MAY change the client and server principal names and types in the AS response and ticket returned from
// those in the request": https://www.rfc-editor.org/rfc/rfc6806#section-6
//
// ASVS v5.0.0-2.2.3: The reply has to name the client that asked, unless canonicalization allows another name.
func (k *ASRep) verifyClient(asReq ASReq) error {
	if types.IsFlagSet(&asReq.ReqBody.KDCOptions, flags.Canonicalize) {
		if len(k.CName.NameString) == 0 || k.CRealm == "" {
			return krberror.NewErrorf(krberror.KRBMsgError, "the response does not name a client")
		}

		return nil
	}

	if !k.CName.Equal(asReq.ReqBody.CName) {
		return krberror.NewErrorf(krberror.KRBMsgError, "CName in response does not match what was requested. Requested: %+v; Reply: %+v", asReq.ReqBody.CName, k.CName)
	}

	if k.CRealm != asReq.ReqBody.Realm {
		return krberror.NewErrorf(krberror.KRBMsgError, "CRealm in response does not match what was requested. Requested: %s; Reply: %s", asReq.ReqBody.Realm, k.CRealm)
	}

	return nil
}

// verifyServer checks the server that the encrypted part of the reply names against the one asked for.
//
// RFC 6806 Section 6 has clients that asked for canonicalization "reject an AS response that changes the server name
// unless the response is protected by such a mechanism or the new server name is one explicitly expected by the client",
// and gives the change of the realm name as the example of one that is. A request to a realm by another of its names,
// such as the NetBIOS name of an Active Directory domain, is answered that way.
//
// ASVS v5.0.0-2.2.3, v5.0.0-9.2.3: The ticket has to be for the service that was asked for.
func (k *ASRep) verifyServer(asReq ASReq) error {
	sname, srealm := asReq.ReqBody.SName, asReq.ReqBody.Realm

	if types.IsFlagSet(&asReq.ReqBody.KDCOptions, flags.Canonicalize) && k.CRealm != srealm {
		if sname.Equal(types.PrincipalName{NameString: []string{"krbtgt", srealm}}) && !k.DecryptedEncPart.SName.Equal(sname) {
			sname = types.PrincipalName{NameType: sname.NameType, NameString: []string{"krbtgt", k.CRealm}}
		}

		srealm = k.CRealm
	}

	if !k.DecryptedEncPart.SName.Equal(sname) {
		return krberror.NewErrorf(krberror.KRBMsgError, "SName in response does not match what was requested. Requested: %v; Reply: %v", sname, k.DecryptedEncPart.SName)
	}

	if k.DecryptedEncPart.SRealm != srealm {
		return krberror.NewErrorf(krberror.KRBMsgError, "SRealm in response does not match what was requested. Requested: %s; Reply: %s", srealm, k.DecryptedEncPart.SRealm)
	}

	return nil
}

// verifyRequestChecksum checks that the request the KDC answered is the one that was sent. RFC 6806 Section 11: "A
// client MUST reject a response for which it sent PA-REQ-ENC-PA-REP if the ENC-PA-REP ticket flag is set and the
// PA-REQ-ENC-PA-REP padata item is absent or the checksum is not successfully verified". A PA-FX-FAST item is there only
// "if the KDC supports FAST", so it is not asked for: https://www.rfc-editor.org/rfc/rfc6806#section-11
//
// ASVS v5.0.0-9.1.1, v5.0.0-16.5.3: A checksum that is missing or doesn't verify is an error.
func (k *ASRep) verifyRequestChecksum(asReq ASReq, key types.EncryptionKey) error {
	i := slices.IndexFunc(k.DecryptedEncPart.EncPAData, func(pa types.PAData) bool {
		return pa.PADataType == patype.PA_REQ_ENC_PA_REP
	})
	if i < 0 {
		return krberror.NewErrorf(krberror.KRBMsgError, "the KDC did not return the checksum of the request that it has to")
	}

	var rep types.PAReqEncPARep

	if err := rep.Unmarshal(k.DecryptedEncPart.EncPAData[i].PADataValue); err != nil {
		return krberror.Errorf(err, krberror.EncodingError, "could not unmarshal the checksum of the request, PA_REQ_ENC_PA_REP")
	}

	et, err := crypto.GetChecksumEType(rep.ChksumType)
	if err != nil {
		return krberror.Errorf(err, krberror.ChksumError, "the checksum of the request in the response cannot be verified")
	}

	b, err := asReq.Marshal()
	if err != nil {
		return krberror.Errorf(err, krberror.EncodingError, "could not marshal the request to verify its checksum")
	}

	if et.GetETypeID() != key.KeyType || !et.VerifyChecksum(key.KeyValue, b, rep.Chksum, keyusage.KEY_USAGE_AS_REQ) {
		return krberror.NewErrorf(krberror.ChksumError, "the checksum of the request in the response is invalid, so the request may have been altered on its way to the KDC")
	}

	return nil
}

// isReferralSName reports whether the service name is that of a ticket granting service, which is what a KDC
// names in place of the requested service when it refers the client to another realm. RFC 6806 Section 8.
func isReferralSName(sname types.PrincipalName) bool {
	return len(sname.NameString) > 0 && sname.NameString[0] == "krbtgt"
}

// DecryptEncPart decrypts the encrypted part of an TGS_REP.
func (k *TGSRep) DecryptEncPart(key types.EncryptionKey) error {
	// ASVS v5.0.0-9.1.1, v5.0.0-11.3.3: The integrity of the reply is verified before its contents are used.
	b, err := crypto.DecryptEncPart(k.EncPart, key, keyusage.TGS_REP_ENCPART_SESSION_KEY)
	if err != nil {
		return krberror.Errorf(err, krberror.DecryptingError, "error decrypting TGS_REP EncPart")
	}

	var denc EncKDCRepPart

	err = denc.Unmarshal(b)
	if err != nil {
		return krberror.Errorf(err, krberror.EncodingError, "error unmarshalling encrypted part")
	}

	k.DecryptedEncPart = denc

	return nil
}

// VerifyOnBehalfOf checks the validity of a TGS_REP answering an S4U2Self or S4U2Proxy request made in the name of
// user.
//
// Verify cannot be used on such a reply as it stands: it requires the reply's client to be the one that asked, and
// the whole point of these exchanges is that it is not. The reply names the user instead, as MS-SFU Sections
// 3.2.5.1.2 and 3.2.5.2.2 have the KDC do. Every other check Verify makes applies unchanged, so it is run against
// the request with the user put in the requester's place.
//
// One allowance Verify makes is withdrawn. Verify accepts a reply naming a ticket granting service in place of the
// service requested, because TGSExchange follows such a referral to the next realm, RFC 6806 Section 8. These
// exchanges follow none, so a referral admitted here would be handed back as the ticket the caller asked for: a cross
// realm TGT standing in for a service ticket. It is refused instead.
//
// ASVS v5.0.0-2.2.3, v5.0.0-6.8.1: The ticket has to be for the user and realm that were asked for.
func (k *TGSRep) VerifyOnBehalfOf(cfg *config.Config, tgsReq TGSReq, user types.PrincipalName, userRealm string) (bool, error) {
	if !k.CName.Equal(user) || k.CRealm != userRealm {
		return false, krberror.NewErrorf(krberror.KRBMsgError, "the ticket is not in the name it was requested for. Requested: %s@%s; Reply: %s@%s", user.PrincipalNameString(), userRealm, k.CName.PrincipalNameString(), k.CRealm)
	}

	if sname := k.DecryptedEncPart.SName; isReferralSName(sname) && !sname.Equal(tgsReq.ReqBody.SName) {
		return false, krberror.NewErrorf(krberror.KRBMsgError, "the KDC answered with a referral to %s instead of a ticket to %s, and a request on behalf of a user is not followed across realms", sname.PrincipalNameString(), tgsReq.ReqBody.SName.PrincipalNameString())
	}

	onBehalfOf := tgsReq
	onBehalfOf.client = user

	return k.Verify(cfg, onBehalfOf)
}

// Verify checks the validity of the TGS_REP message.
func (k *TGSRep) Verify(cfg *config.Config, tgsReq TGSReq) (bool, error) {
	// ASVS v5.0.0-2.2.3: The reply has to name the client that asked.
	if cname := tgsReq.clientName(); !k.CName.Equal(cname) {
		return false, krberror.NewErrorf(krberror.KRBMsgError, "CName in response does not match what was requested. Requested: %+v; Reply: %+v", cname, k.CName)
	}

	if k.Ticket.Realm != tgsReq.ReqBody.Realm {
		return false, krberror.NewErrorf(krberror.KRBMsgError, "realm in response ticket does not match what was requested. Requested: %s; Reply: %s", tgsReq.ReqBody.Realm, k.Ticket.Realm)
	}

	// ASVS v5.0.0-2.2.3: The reply has to be for this request, so an old one cannot be replayed.
	if k.DecryptedEncPart.Nonce != tgsReq.ReqBody.Nonce {
		return false, krberror.NewErrorf(krberror.KRBMsgError, "possible replay attack, nonce in response does not match that in request")
	}
	// RFC 4120 Section 3.3.4: "The server name returned in the reply is the true principal name of the service."
	// RFC 6806 Section 6 holds the KDC to it even when canonicalization is requested: "Names MUST NOT be changed
	// in the response to a TGS request, although it is common for KDCs to maintain a set of aliases for service
	// principals ... in the TGS request, the client receives a ticket for the alias requested." Canonicalization
	// rewrites names in an AS reply, not in this one.
	//
	// A referral is the one reply that legitimately names something else: rather than the service, it carries a
	// cross realm ticket granting ticket for the next hop, which the caller follows. RFC 6806 Section 8.
	//
	// The name in the encrypted part is the one compared, because it is the only one the KDC authenticated. The
	// copy in the ticket is plaintext and, as Section 6 puts it, "can be changed by parties other than the KDC".
	//
	// ASVS v5.0.0-2.2.3, v5.0.0-9.2.3: The ticket has to be for the service that was asked for. The name compared is
	// the one that the KDC protected.
	if !k.DecryptedEncPart.SName.Equal(tgsReq.ReqBody.SName) && !isReferralSName(k.DecryptedEncPart.SName) {
		return false, krberror.NewErrorf(krberror.KRBMsgError,
			"SName in response does not match what was requested. Requested: %s; Reply: %s",
			tgsReq.ReqBody.SName.PrincipalNameString(), k.DecryptedEncPart.SName.PrincipalNameString())
	}

	// The plaintext copy is what the application server is presented with, so a reply whose two names disagree
	// is one where the unprotected copy has been altered on the way here.
	//
	// ASVS v5.0.0-2.2.3: A change to the unprotected copy of the name is detected.
	if !k.Ticket.SName.Equal(k.DecryptedEncPart.SName) {
		return false, krberror.NewErrorf(krberror.KRBMsgError,
			"SName in the ticket does not match the SName in the encrypted part of the response. Ticket: %s; Reply: %s",
			k.Ticket.SName.PrincipalNameString(), k.DecryptedEncPart.SName.PrincipalNameString())
	}

	if k.DecryptedEncPart.SRealm != tgsReq.ReqBody.Realm {
		return false, krberror.NewErrorf(krberror.KRBMsgError, "SRealm in response does not match what was requested. Requested: %s; Reply: %s", tgsReq.ReqBody.Realm, k.DecryptedEncPart.SRealm)
	}

	if len(k.DecryptedEncPart.CAddr) > 0 {
		// When TGS_REQ has both IPv4s and IPv6s, it's possible that TGS_REP only has IPv4s.
		// Addresses in TGS_REQ != TGS_REP in the case and equality check fails.
		// We only check all the TGS_REP's addresses are included in TGS_REQ here.
		for _, a := range k.DecryptedEncPart.CAddr {
			// ASVS v5.0.0-2.2.3: The addresses of the ticket have to be among those that were asked for.
			if !types.HostAddressesContains(tgsReq.ReqBody.Addresses, a) {
				return false, krberror.NewErrorf(krberror.KRBMsgError, "all addresses listed in the TGS_REP are not in the TGS_REQ")
			}
		}
	}

	// RFC 4120 Section 5.3 makes the start time optional and has the authentication time stand in for it when it is not
	// there. That is the time of the initial authentication, which may be long past, so only a start time given shows
	// how the clocks compare. https://www.rfc-editor.org/rfc/rfc4120#section-5.3
	skew, now := cfg.LibDefaults.Clockskew, time.Now().UTC()
	start, auth := k.DecryptedEncPart.StartTime, k.DecryptedEncPart.AuthTime

	// ASVS v5.0.0-9.2.1: The times of the reply have to be plausible.
	if (start.IsZero() && auth.Sub(now) > skew) ||
		(!start.IsZero() && start.Sub(now).Abs() > skew && auth.Sub(now).Abs() > skew) {
		return false, krberror.NewErrorf(krberror.KRBMsgError, "clock skew with KDC too large. Greater than %v seconds.", skew.Seconds())
	}

	return true, nil
}
