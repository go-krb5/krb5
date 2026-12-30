// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package messages

import (
	"fmt"
	"time"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/asn1tools"
	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/iana"
	"github.com/go-krb5/krb5/iana/asn1apptag"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/iana/msgtype"
	"github.com/go-krb5/krb5/krberror"
	"github.com/go-krb5/krb5/types"
)

type marshalKRBPriv struct {
	PVNO int `asn1:"explicit,tag:0"`

	MsgType int `asn1:"explicit,tag:1"`

	EncPart types.EncryptedData `asn1:"explicit,tag:3"`
}

// KRBPriv implements RFC 4120 type: https://tools.ietf.org/html/rfc4120#section-5.7.1.
type KRBPriv struct {
	PVNO int `asn1:"explicit,tag:0"`

	MsgType int `asn1:"explicit,tag:1"`

	EncPart types.EncryptedData `asn1:"explicit,tag:3"`

	DecryptedEncPart EncKrbPrivPart
}

// EncKrbPrivPart is the encrypted part of KRB_PRIV.
//
// RFC4120 §5.7.1 (INFO / FULL): the time, sequence number and address of the recipient are optional.
type EncKrbPrivPart struct {
	UserData       []byte            `asn1:"explicit,tag:0"`
	Timestamp      time.Time         `asn1:"generalized,optional,explicit,tag:1"`
	Usec           int               `asn1:"optional,explicit,tag:2"`
	SequenceNumber int64             `asn1:"optional,explicit,tag:3"`
	SAddress       types.HostAddress `asn1:"explicit,tag:4"`
	RAddress       types.HostAddress `asn1:"optional,explicit,tag:5"`
}

// NewKRBPriv returns a new KRBPriv type.
func NewKRBPriv(part EncKrbPrivPart) KRBPriv {
	// RFC4120 §3.5 (MAY / FULL): a message can be made for data that is confidential, and changing a password uses it.
	return KRBPriv{
		PVNO:             iana.PVNO,
		MsgType:          msgtype.KRB_PRIV,
		DecryptedEncPart: part,
	}
}

// Unmarshal bytes b into the KRBPriv struct.
//
// ASVS v5.0.0-1.5.2 (L2 / FULL): the data is only decoded to this fixed type.
func (k *KRBPriv) Unmarshal(b []byte) error {
	var m marshalKRBPriv

	_, err := asn1.UnmarshalWithParams(b, &m, fmt.Sprintf("application,explicit,tag:%v", asn1apptag.KRBPriv))
	if err != nil {
		return processUnmarshalReplyError(b, err)
	}

	*k = KRBPriv{PVNO: m.PVNO, MsgType: m.MsgType, EncPart: m.EncPart}

	expectedMsgType := msgtype.KRB_PRIV
	// ASVS v5.0.0-9.2.2 (L2 / FULL): a message of another type is refused.
	if k.MsgType != expectedMsgType {
		return krberror.NewErrorf(krberror.KRBMsgError, "message ID does not indicate a KRB_PRIV. Expected: %v; Actual: %v", expectedMsgType, k.MsgType)
	}

	return nil
}

// Unmarshal bytes b into the EncKrbPrivPart struct.
//
// ASVS v5.0.0-1.5.2 (L2 / FULL): the data is only decoded to this fixed type.
func (k *EncKrbPrivPart) Unmarshal(b []byte) error {
	_, err := asn1.UnmarshalWithParams(b, k, fmt.Sprintf("application,explicit,tag:%v", asn1apptag.EncKrbPrivPart))
	if err != nil {
		return krberror.Errorf(err, krberror.EncodingError, "KRB_PRIV unmarshal error")
	}

	return nil
}

// Marshal the KRBPriv.
func (k *KRBPriv) Marshal() ([]byte, error) {
	tk := marshalKRBPriv{
		PVNO:    k.PVNO,
		MsgType: k.MsgType,
		EncPart: k.EncPart,
	}

	b, err := asn1tools.Marshal(tk)
	if err != nil {
		return []byte{}, err
	}

	b = asn1tools.AddASNAppTag(b, asn1apptag.KRBPriv)

	return b, nil
}

// EncryptEncPart encrypts the DecryptedEncPart within the KRBPriv.
// Use to prepare for marshaling.
func (k *KRBPriv) EncryptEncPart(key types.EncryptionKey) error {
	// RFC4120 §3.5.1 (MUST / NONE): a message needs a timestamp or a sequence number. One that has neither is encrypted
	// without an error, so the caller has to set them.
	b, err := asn1tools.Marshal(k.DecryptedEncPart)
	if err != nil {
		return err
	}

	b = asn1tools.AddASNAppTag(b, asn1apptag.EncKrbPrivPart)

	// The key is the session key or a subkey, and RFC 4120 Section 5.2.9 has the kvno "only present in messages
	// encrypted under long lasting keys, such as principals' secret keys", so none is written.
	//
	// ASVS v5.0.0-11.3.3 (L2 / FULL): the data is encrypted and its integrity is protected.
	// RFC4120 §5.7.1 (INFO / FULL): the encrypted part has the key usage 13.
	k.EncPart, err = crypto.GetEncryptedData(b, key, keyusage.KRB_PRIV_ENCPART, 0)
	if err != nil {
		return err
	}

	return nil
}

// DecryptEncPart decrypts the encrypted part of the KRBPriv message.
//
// ASVS v5.0.0-11.3.3 (L2 / FULL): the integrity of the message is verified before it is decoded.
// ASVS v5.0.0-2.2.3 (L2 / SCOPE): the time, sequence number and addresses aren't checked. Compare them with what is
// expected, to detect a message that is replayed or reflected.
func (k *KRBPriv) DecryptEncPart(key types.EncryptionKey) error {
	// RFC4120 §3.5.2 (INFO / PARTIAL): a message that was modified is refused, but the error is not a
	// KRB_AP_ERR_BAD_INTEGRITY.
	b, err := crypto.DecryptEncPart(k.EncPart, key, keyusage.KRB_PRIV_ENCPART)
	if err != nil {
		return fmt.Errorf("error decrypting KRBPriv EncPart: %w", err)
	}

	// RFC4120 §3.5.2 (MUST / NONE): the addresses have to be verified by the recipient. They are only decoded, like the
	// time and the sequence number, so the caller has to check them.
	err = k.DecryptedEncPart.Unmarshal(b)
	if err != nil {
		return fmt.Errorf("error unmarshalling encrypted part: %w", err)
	}

	return nil
}
