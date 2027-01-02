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

	// What the FAST response has for the reply, or nil if it has none.
	fast *fastReply

	// The key of a pre-authentication mechanism that replaces the long-term key, or nil.
	preAuthKey *types.EncryptionKey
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
//
// RFC4120 §5.2.4 (SHOULD / PARTIAL): types and error numbers are limited to 32 bits. The nonce, sequence numbers, key
// versions and microseconds of messages are decoded to 64 bits, and a value out of their range is not refused.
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
//
// RFC4120 §5.4.2 (MUST / PARTIAL): the type is kept next to the time, for an application to interpret it with. The
// library uses neither.
// RFC4120 §5.4.2 (MAY / PARTIAL): an application can show these times to the user. The library does not log or return
// them on its own.
type LastReq struct {
	LRType  int32     `asn1:"explicit,tag:0"`
	LRValue time.Time `asn1:"generalized,explicit,tag:1"`
}

// Unmarshal bytes b into the ASRep struct.
//
// ASVS v5.0.0-1.5.2 (L2 / FULL): the data is only decoded to this fixed type.
func (k *ASRep) Unmarshal(b []byte) error {
	var m marshalKDCRep

	_, err := asn1.UnmarshalWithParams(b, &m, fmt.Sprintf("application,explicit,tag:%v", asn1apptag.ASREP))
	if err != nil {
		return processUnmarshalReplyError(b, err)
	}

	// ASVS v5.0.0-9.2.2 (L2 / FULL): a message of another type is refused.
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
// ASVS v5.0.0-1.5.2 (L2 / FULL): the data is only decoded to this fixed type.
func (k *TGSRep) Unmarshal(b []byte) error {
	var m marshalKDCRep

	_, err := asn1.UnmarshalWithParams(b, &m, fmt.Sprintf("application,explicit,tag:%v", asn1apptag.TGSREP))
	if err != nil {
		return processUnmarshalReplyError(b, err)
	}

	// ASVS v5.0.0-9.2.2 (L2 / FULL): a message of another type is refused.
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
// ASVS v5.0.0-1.5.2 (L2 / FULL): the data is only decoded to this fixed type.
func (e *EncKDCRepPart) Unmarshal(b []byte) error {
	_, err := asn1.UnmarshalWithParams(b, e, fmt.Sprintf("application,explicit,tag:%v", asn1apptag.EncASRepPart))
	if err != nil {
		// Try using tag 26
		// Ref: RFC 4120 - mentions that some implementations use application tag number 26 whether or not the reply is
		// a AS-REP or a TGS-REP.
		//
		// RFC4120 §5.4.2 (MAY / FULL): the tags 25 and 26 are accepted in either reply.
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

// SetReplyKey sets the key that replaces the long-term key of the client in the reply, for DecryptEncPart and Verify.
// It is for pre-authentication with a key of its own, such as PKINIT or SPAKE. Only give a key that is known to be
// shared with the KDC.
//
// RFC6113 §3.3 (MUST / FULL): PKINIT replaces the reply key with one from a key exchange, and the KDC is verified with its
// certificate first. FAST can still strengthen that key.
func (k *ASRep) SetReplyKey(key types.EncryptionKey) { k.preAuthKey = &key }

func (k *ASRep) longTermKey(c *credentials.Credentials) (types.EncryptionKey, error) {
	if k.preAuthKey != nil {
		// ASVS v5.0.0-9.1.2 (L1 / FULL): a key is only used with its own encryption type.
		if k.preAuthKey.KeyType != k.EncPart.EType {
			return types.EncryptionKey{}, krberror.NewErrorf(krberror.DecryptingError, "the reply is encrypted with encryption type %d, but the key is of type %d", k.EncPart.EType, k.preAuthKey.KeyType)
		}

		return *k.preAuthKey, nil
	}

	var (
		key types.EncryptionKey
		err error
	)

	if c.HasKeytab() {
		// The KDC may have canonicalized the name, but only the key of the principal that logs in proves anything. The keytab
		// can have those of others, which must not be able to answer for it.
		//
		// ASVS v5.0.0-9.1.3 (L1 / FULL): the key is that of the principal which logs in, whatever name the reply has.
		key, _, err = c.Keytab().GetEncryptionKey(c.CName(), c.Realm(), k.EncPart.KVNO, k.EncPart.EType)
		if err != nil {
			return key, krberror.Errorf(err, krberror.DecryptingError, "error decrypting AS_REP encrypted part")
		}
	}

	if !c.HasKeytab() && c.HasPassword() {
		// ASVS v5.0.0-11.4.4 (L2 / PARTIAL): the parameters come from the reply before it is verified. The encryption
		// types refuse fewer iterations than their default, but that is less than what ASVS has as the minimum.
		key, _, err = crypto.GetKeyFromPassword(c.Password(), k.CName, k.CRealm, k.EncPart.EType, k.PAData)
		if err != nil {
			return key, krberror.Errorf(err, krberror.DecryptingError, "error decrypting AS_REP encrypted part")
		}

		// The key is of another type if the hints have no entry for that of the reply, which says what the reply is
		// encrypted with: https://www.rfc-editor.org/rfc/rfc4120#section-5.2.9
		//
		// ASVS v5.0.0-9.1.2 (L1 / FULL): a key is only used with its own encryption type.
		if key.KeyType != k.EncPart.EType {
			return key, krberror.NewErrorf(krberror.DecryptingError, "the reply is encrypted with encryption type %d, but the KDC only gave what is needed for a key of type %d", k.EncPart.EType, key.KeyType)
		}
	}

	if !c.HasKeytab() && !c.HasPassword() {
		return key, krberror.NewErrorf(krberror.DecryptingError, "no secret available in credentials to perform decryption of AS_REP encrypted part")
	}

	return key, nil
}

// DecryptEncPart decrypts the encrypted part of an AS_REP. It returns the reply key, which is the long-term key of the
// client unless the KDC has strengthened it with FAST.
func (k *ASRep) DecryptEncPart(c *credentials.Credentials) (types.EncryptionKey, error) {
	_, key, err := k.decryptEncPart(c)

	return key, err
}

func (k *ASRep) decryptEncPart(c *credentials.Credentials) (longTermKey, key types.EncryptionKey, err error) {
	if longTermKey, err = k.longTermKey(c); err != nil {
		return longTermKey, key, err
	}

	if key, err = k.fast.replyKey(longTermKey); err != nil {
		return longTermKey, key, err
	}

	// ASVS v5.0.0-9.1.1 (L1 / FULL): a valid reply shows that the KDC knows the key of the client.
	// ASVS v5.0.0-11.3.3 (L2 / FULL): the integrity of the reply is verified before it is decoded.
	// RFC6113 §2.1 (MUST / FULL): the reply is always verified with the long-term key, which FAST can only strengthen, or
	// with the key of PKINIT or SPAKE that replaces it.
	// RFC6113 §3.4 (INFO / FULL): the KDC is authenticated by its knowledge of the key.
	// RFC4120 §3.1.5 (INFO / FULL): the reply is decrypted with the secret key of the client, which verifies it.
	b, err := crypto.DecryptEncPart(k.EncPart, key, keyusage.AS_REP_ENCPART)
	if err != nil {
		return longTermKey, key, krberror.Errorf(err, krberror.DecryptingError, "error decrypting AS_REP encrypted part")
	}

	var denc EncKDCRepPart

	err = denc.Unmarshal(b)
	if err != nil {
		return longTermKey, key, krberror.Errorf(err, krberror.EncodingError, "error unmarshalling decrypted encpart of AS_REP")
	}

	k.DecryptedEncPart = denc

	return longTermKey, key, nil
}

// Verify checks the validity of AS_REP message.
func (k *ASRep) Verify(cfg *config.Config, creds *credentials.Credentials, asReq ASReq) (bool, error) { //nolint:gocyclo // One check after the other, which are easier to audit together.
	if err := k.verifyClient(asReq); err != nil {
		return false, err
	}

	longTermKey, key, err := k.decryptEncPart(creds)
	if err != nil {
		return false, krberror.Errorf(err, krberror.DecryptingError, "error decrypting EncPart of AS_REP")
	}

	if asReq.PAData.Contains(patype.PA_ENCRYPTED_CHALLENGE) {
		if err = k.fast.verifyChallenge(k.PAData, longTermKey); err != nil {
			return false, err
		}
	}

	// ASVS v5.0.0-2.2.3 (L2 / FULL): the reply has to be for this request, so an old one cannot be replayed.
	// RFC4120 §3.1 (MUST / FULL): the nonce of the reply is compared to that of the request.
	// RFC4120 §5.4.2 (INFO / FULL): the nonce has to be that of the request.
	if k.DecryptedEncPart.Nonce != asReq.ReqBody.Nonce {
		return false, krberror.NewErrorf(krberror.KRBMsgError, "possible replay attack, nonce in response does not match that in request")
	}

	// RFC4120 §5.4.2 (MAY / PARTIAL): the names, addresses and times are compared with the request, but not the flags.
	// A ticket that is not forwardable or renewable although this was asked for is accepted.
	if err = k.verifyServer(asReq); err != nil {
		return false, err
	}

	// RFC4120 §3.1.5 (INFO / PARTIAL): the addresses are compared to those of the request, but when it had none the
	// addresses in a reply are not noticed.
	if len(asReq.ReqBody.Addresses) > 0 {
		// ASVS v5.0.0-2.2.3 (L2 / FULL): the addresses of the ticket have to be those that were asked for.
		if !types.HostAddressesEqual(k.DecryptedEncPart.CAddr, asReq.ReqBody.Addresses) {
			return false, krberror.NewErrorf(krberror.KRBMsgError, "addresses listed in the AS_REP does not match those listed in the AS_REQ")
		}
	}

	t := time.Now().UTC()
	// ASVS v5.0.0-9.2.1 (L1 / PARTIAL): the time of authentication has to be within the clock skew, but the end time of
	// the ticket isn't checked here.
	// RFC4120 §3.1.5 (INFO / FULL): the time of the KDC is compared to the local one, and the reply is refused if they
	// differ by more than clockskew.
	// RFC4120 §3.1.5 (MUST / FULL): the system clock is never changed, and no offset to the clock of the KDC is kept
	// either, as kdc_timesync has no effect.
	if t.Sub(k.DecryptedEncPart.AuthTime) > cfg.LibDefaults.Clockskew || k.DecryptedEncPart.AuthTime.Sub(t) > cfg.LibDefaults.Clockskew {
		return false, krberror.NewErrorf(krberror.KRBMsgError, "clock skew with KDC too large. Greater than %v seconds", cfg.LibDefaults.Clockskew.Seconds())
	}

	// RFC4120 §2 (MUST / NONE): the client has to confirm that the ticket meets its needs. The flags, the end time and
	// the renew-till time are not compared to those that were requested.
	// RFC8062 §4.3 (MUST / FULL): a ticket without the anonymous flag is refused when the request had the anonymous option,
	// unless the client was anonymous itself.
	if types.IsFlagSet(&asReq.ReqBody.KDCOptions, flags.RequestAnonymous) && !asReq.ReqBody.CName.IsAnonymous() && !types.IsFlagSet(&k.DecryptedEncPart.Flags, flags.Anonymous) {
		return false, krberror.NewErrorf(krberror.KRBMsgError, "the ticket is not anonymous, although this was asked for")
	}

	if asReq.PAData.Contains(patype.PA_REQ_ENC_PA_REP) && types.IsFlagSet(&k.DecryptedEncPart.Flags, flags.EncPARep) {
		// RFC6806 §11 (MUST / FULL): the reply is refused when the flag is set and the checksum is absent or wrong.
		if err = k.verifyRequestChecksum(asReq, key); err != nil {
			return false, err
		}
	}

	return true, nil
}

// ASVS v5.0.0-2.2.3 (L2 / PARTIAL): the reply has to name the client that asked. With the canonicalize setting, which
// is off by default, any name is accepted, and it isn't protected.
func (k *ASRep) verifyClient(asReq ASReq) error {
	if asReq.ReqBody.CName.IsAnonymous() {
		// RFC8062 §4.1.1 (MUST / FULL): the realm of an anonymous client is the anonymous realm.
		// RFC8062 §8 (MUST / FULL): a ticket that isn't for the anonymous principal is refused.
		if !k.CName.IsAnonymous() || k.CRealm != types.AnonymousRealm {
			return krberror.NewErrorf(krberror.KRBMsgError, "the response is for %s@%s and not for the anonymous client", k.CName.PrincipalNameString(), k.CRealm)
		}

		return nil
	}

	if types.IsFlagSet(&asReq.ReqBody.KDCOptions, flags.Canonicalize) {
		// RFC6806 §3 (MAY / FULL): the reply can name another client when canonicalization was asked for.
		// RFC6806 §6 (MAY / PARTIAL): another name of the client is accepted whether or not the reply shows that the
		// KDC detects modified requests.
		// RFC6806 §13.1 (INFO / PARTIAL): the reply can be for another account of the user with the same password. That
		// is only noticed when the KDC sets the flag that has the checksum of the request verified.
		if len(k.CName.NameString) == 0 || k.CRealm == "" {
			return krberror.NewErrorf(krberror.KRBMsgError, "the response does not name a client")
		}

		return nil
	}

	// RFC4120 §3.1.5 (INFO / FULL): the name and realm of the client are compared to those of the request, unless it had
	// the canonicalize option, with which the KDC can change them.
	if !k.CName.Equal(asReq.ReqBody.CName) {
		return krberror.NewErrorf(krberror.KRBMsgError, "CName in response does not match what was requested. Requested: %+v; Reply: %+v", asReq.ReqBody.CName, k.CName)
	}

	if k.CRealm != asReq.ReqBody.Realm {
		return krberror.NewErrorf(krberror.KRBMsgError, "CRealm in response does not match what was requested. Requested: %s; Reply: %s", asReq.ReqBody.Realm, k.CRealm)
	}

	return nil
}

// ASVS v5.0.0-2.2.3 (L2 / PARTIAL): the service in the encrypted part has to be the one that was asked for. The
// unprotected copy in the ticket isn't compared, as it is for a TGS_REP.
func (k *ASRep) verifyServer(asReq ASReq) error {
	sent := asReq.ReqBody
	sname, srealm := sent.SName, sent.Realm

	if types.IsFlagSet(&sent.KDCOptions, flags.Canonicalize) && k.CRealm != srealm && !sent.CName.IsAnonymous() {
		// RFC6806 §6 (SHOULD / FULL): the only other server name that is accepted is the ticket-granting service of the
		// realm of the client.
		// RFC6806 §13 (SHOULD / FULL): the only other server name that is accepted is the ticket-granting service of
		// the realm of the client.
		if sname.Equal(types.PrincipalName{NameString: []string{tgsName, srealm}}) && !k.DecryptedEncPart.SName.Equal(sname) {
			sname = types.PrincipalName{NameType: sname.NameType, NameString: []string{tgsName, k.CRealm}}
		}

		srealm = k.CRealm
	}

	// RFC4120 §3.1.5 (INFO / FULL): the name and realm of the server are compared to those of the request. They are
	// taken from the encrypted part, and those of the ticket are not looked at.
	// RFC6806 §13 (MUST / FULL): the name of the password-changing service cannot be changed by the reply, whatever was
	// asked for.
	if !k.DecryptedEncPart.SName.Equal(sname) {
		return krberror.NewErrorf(krberror.KRBMsgError, "SName in response does not match what was requested. Requested: %v; Reply: %v", sname, k.DecryptedEncPart.SName)
	}

	if k.DecryptedEncPart.SRealm != srealm {
		return krberror.NewErrorf(krberror.KRBMsgError, "SRealm in response does not match what was requested. Requested: %s; Reply: %s", srealm, k.DecryptedEncPart.SRealm)
	}

	return nil
}

// ASVS v5.0.0-4.1.5 (L3 / FULL): the KDC returns a keyed checksum of the request it received, if it supports this, so a
// change on the way is detected.
// ASVS v5.0.0-16.5.3 (L2 / FULL): a checksum that is missing or cannot be verified is an error.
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

	sent := asReq
	if k.fast != nil {
		sent = k.fast.sent
	}

	b, err := sent.Marshal()
	if err != nil {
		return krberror.Errorf(err, krberror.EncodingError, "could not marshal the request to verify its checksum")
	}

	// RFC3961 §4 (INFO / FULL): the checksum type has to be the one that is associated with the key.
	// RFC6806 §11 (MUST / FULL): the checksum has to be of the type for the reply key, over the request that was sent.
	if et.GetETypeID() != key.KeyType || !et.VerifyChecksum(key.KeyValue, b, rep.Chksum, keyusage.KEY_USAGE_AS_REQ) {
		return krberror.NewErrorf(krberror.ChksumError, "the checksum of the request in the response is invalid, so the request may have been altered on its way to the KDC")
	}

	return nil
}

func isReferralSName(sname types.PrincipalName) bool {
	return len(sname.NameString) > 0 && sname.NameString[0] == tgsName
}

// DecryptEncPart decrypts the encrypted part of an TGS_REP.
func (k *TGSRep) DecryptEncPart(key types.EncryptionKey) error {
	return k.decryptEncPart(key, keyusage.TGS_REP_ENCPART_SESSION_KEY)
}

// DecryptEncPartWithSubkey decrypts the encrypted part of a TGS_REP to a request whose authenticator has a subkey, which
// TGSReq.Armor gives it. Call Unarmor first if the reply is protected with FAST.
func (k *TGSRep) DecryptEncPartWithSubkey(subkey types.EncryptionKey) error {
	key, err := k.fast.replyKey(subkey)
	if err != nil {
		return err
	}

	return k.decryptEncPart(key, keyusage.TGS_REP_ENCPART_AUTHENTICATOR_SUB_KEY)
}

func (k *TGSRep) decryptEncPart(key types.EncryptionKey, usage uint32) error {
	// ASVS v5.0.0-9.1.1 (L1 / FULL): only the KDC and this client have the key that the reply has to be encrypted with.
	// ASVS v5.0.0-11.3.3 (L2 / FULL): the integrity of the reply is verified before it is decoded.
	// RFC4120 §3.3.4 (INFO / FULL): the reply is decrypted with the subkey when the request has one, and with the session
	// key otherwise.
	b, err := crypto.DecryptEncPart(k.EncPart, key, usage)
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
// ASVS v5.0.0-2.2.3 (L2 / FULL): the ticket has to be for the user and realm that were asked for.
// ASVS v5.0.0-6.8.1 (L2 / FULL): a ticket for a user of the same name in another realm is refused.
func (k *TGSRep) VerifyOnBehalfOf(cfg *config.Config, tgsReq TGSReq, user types.PrincipalName, userRealm string) (bool, error) {
	// MS-SFU §1.5 (INFO / FULL): a KDC that does not support S4U is detected by the name of the client in the reply.
	// MS-SFU §3.1.5.2.4 (INFO / FULL): a reply in the name of the service instead of the user is refused.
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
func (k *TGSRep) Verify(cfg *config.Config, tgsReq TGSReq) (bool, error) { //nolint:gocyclo // One check after the other, which are easier to audit together.
	// ASVS v5.0.0-2.2.3 (L2 / FULL): the reply has to name the client that asked.
	// RFC8062 §4.2 (MUST / PARTIAL): a client with an anonymous ticket keeps its anonymous name. A client with a normal
	// one cannot get an anonymous ticket, as the reply is refused for its other name.
	// RFC4120 §3.3.4 (INFO / PARTIAL): the name of the client is compared to that of the request, but its realm is not.
	// VerifyOnBehalfOf compares both.
	if cname := tgsReq.clientName(); !k.CName.Equal(cname) {
		return false, krberror.NewErrorf(krberror.KRBMsgError, "CName in response does not match what was requested. Requested: %+v; Reply: %+v", cname, k.CName)
	}

	if k.Ticket.Realm != tgsReq.ReqBody.Realm {
		return false, krberror.NewErrorf(krberror.KRBMsgError, "realm in response ticket does not match what was requested. Requested: %s; Reply: %s", tgsReq.ReqBody.Realm, k.Ticket.Realm)
	}

	// ASVS v5.0.0-2.2.3 (L2 / FULL): the reply has to be for this request, so an old one cannot be replayed.
	// RFC4120 §3.3.4 (INFO / FULL): the nonce of the reply is compared to that of the request.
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
	// ASVS v5.0.0-2.2.3 (L2 / FULL): the service in the encrypted part has to be the one that was asked for, or a
	// ticket-granting service in a referral.
	// RFC4120 §3.3.4 (INFO / FULL): the name of the server has to be the one that was requested, or that of a ticket
	// granting service in the case of a referral.
	// RFC6806 §6 (MUST / FULL): a TGS reply with another name than the one requested is refused, unless it is a
	// referral.
	if !k.DecryptedEncPart.SName.Equal(tgsReq.ReqBody.SName) && !isReferralSName(k.DecryptedEncPart.SName) {
		return false, krberror.NewErrorf(krberror.KRBMsgError,
			"SName in response does not match what was requested. Requested: %s; Reply: %s",
			tgsReq.ReqBody.SName.PrincipalNameString(), k.DecryptedEncPart.SName.PrincipalNameString())
	}

	// The plaintext copy is what the application server is presented with, so a reply whose two names disagree
	// is one where the unprotected copy has been altered on the way here.
	//
	// ASVS v5.0.0-2.2.3 (L2 / FULL): a change to the unprotected copy of the name in the ticket is detected.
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
			// ASVS v5.0.0-2.2.3 (L2 / FULL): the addresses of the ticket have to be among those that were asked for.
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

	// ASVS v5.0.0-9.2.1 (L1 / PARTIAL): the start time or the time of authentication has to be within the clock skew,
	// but the end time of the ticket isn't checked here.
	// RFC4120 §2 (MUST / NONE): the client has to confirm that the ticket meets its needs. The flags, the end time and
	// the renew-till time are not compared to those that were requested.
	if (start.IsZero() && auth.Sub(now) > skew) ||
		(!start.IsZero() && start.Sub(now).Abs() > skew && auth.Sub(now).Abs() > skew) {
		return false, krberror.NewErrorf(krberror.KRBMsgError, "clock skew with KDC too large. Greater than %v seconds.", skew.Seconds())
	}

	return true, nil
}
