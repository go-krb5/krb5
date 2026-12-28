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

// marshalKRBPriv is the wire form of a KRBPriv: the fields RFC 4120 Section 5.7.1 defines, and nothing else. See
// marshalTicket in ticket.go for why the decrypted part cannot be a tagged field of the type callers hold.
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
	return KRBPriv{
		PVNO:             iana.PVNO,
		MsgType:          msgtype.KRB_PRIV,
		DecryptedEncPart: part,
	}
}

// Unmarshal bytes b into the KRBPriv struct.
//
// ASVS v5.0.0-1.5.2: Untrusted data is only decoded to this fixed type.
func (k *KRBPriv) Unmarshal(b []byte) error {
	var m marshalKRBPriv

	_, err := asn1.UnmarshalWithParams(b, &m, fmt.Sprintf("application,explicit,tag:%v", asn1apptag.KRBPriv))
	if err != nil {
		return processUnmarshalReplyError(b, err)
	}

	*k = KRBPriv{PVNO: m.PVNO, MsgType: m.MsgType, EncPart: m.EncPart}

	expectedMsgType := msgtype.KRB_PRIV
	// ASVS v5.0.0-9.2.2: A message of another type is refused.
	if k.MsgType != expectedMsgType {
		return krberror.NewErrorf(krberror.KRBMsgError, "message ID does not indicate a KRB_PRIV. Expected: %v; Actual: %v", expectedMsgType, k.MsgType)
	}

	return nil
}

// Unmarshal bytes b into the EncKrbPrivPart struct.
//
// ASVS v5.0.0-1.5.2: Untrusted data is only decoded to this fixed type.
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
	b, err := asn1tools.Marshal(k.DecryptedEncPart)
	if err != nil {
		return err
	}

	b = asn1tools.AddASNAppTag(b, asn1apptag.EncKrbPrivPart)

	// The key is the session key or a subkey, and RFC 4120 Section 5.2.9 has the kvno "only present in messages
	// encrypted under long lasting keys, such as principals' secret keys", so none is written.
	//
	// ASVS v5.0.0-11.3.3: The data is encrypted and its integrity protected.
	k.EncPart, err = crypto.GetEncryptedData(b, key, keyusage.KRB_PRIV_ENCPART, 0)
	if err != nil {
		return err
	}

	return nil
}

// DecryptEncPart decrypts the encrypted part of the KRBPriv message.
//
// ASVS v5.0.0-9.1.1, v5.0.0-11.3.3: The integrity of the message is verified before its contents are used.
//
// MISS ASVS v5.0.0-2.2.3: Related data should be checked together. The time, sequence number and addresses aren't, so
// the caller has to detect replayed messages.
func (k *KRBPriv) DecryptEncPart(key types.EncryptionKey) error {
	b, err := crypto.DecryptEncPart(k.EncPart, key, keyusage.KRB_PRIV_ENCPART)
	if err != nil {
		return fmt.Errorf("error decrypting KRBPriv EncPart: %w", err)
	}

	err = k.DecryptedEncPart.Unmarshal(b)
	if err != nil {
		return fmt.Errorf("error unmarshalling encrypted part: %w", err)
	}

	return nil
}
