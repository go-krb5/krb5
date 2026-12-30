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
	"github.com/go-krb5/krb5/iana/asn1apptag"
	"github.com/go-krb5/krb5/iana/msgtype"
	"github.com/go-krb5/krb5/krberror"
	"github.com/go-krb5/krb5/types"
)

// APRep implements RFC 4120 KRB_AP_REP: https://tools.ietf.org/html/rfc4120#section-5.5.2.
type APRep struct {
	PVNO    int                 `asn1:"explicit,tag:0"`
	MsgType int                 `asn1:"explicit,tag:1"`
	EncPart types.EncryptedData `asn1:"explicit,tag:2"`
}

// EncAPRepPart is the encrypted part of KRB_AP_REP.
//
// RFC4120 §5.1.2 (SHOULD / FULL): an optional integer that is left out is decoded as zero, here the sequence number.
// RFC4120 §5.5.2 (INFO / FULL): the subkey and the sequence number are optional, and both are decoded for the caller.
type EncAPRepPart struct {
	CTime          time.Time           `asn1:"generalized,explicit,tag:0"`
	Cusec          int                 `asn1:"explicit,tag:1"`
	Subkey         types.EncryptionKey `asn1:"optional,explicit,tag:2"`
	SequenceNumber int64               `asn1:"optional,explicit,tag:3"`
}

// Unmarshal bytes b into the APRep struct.
//
// ASVS v5.0.0-1.5.2 (L2 / FULL): the data is only decoded to this fixed type.
func (a *APRep) Unmarshal(b []byte) error {
	_, err := asn1.UnmarshalWithParams(b, a, fmt.Sprintf("application,explicit,tag:%v", asn1apptag.APREP))
	if err != nil {
		return processUnmarshalReplyError(b, err)
	}

	expectedMsgType := msgtype.KRB_AP_REP
	// ASVS v5.0.0-9.2.2 (L2 / FULL): a message of another type is refused.
	if a.MsgType != expectedMsgType {
		return krberror.NewErrorf(krberror.KRBMsgError, "message ID does not indicate a KRB_AP_REP. Expected: %v; Actual: %v", expectedMsgType, a.MsgType)
	}

	return nil
}

// Marshal the APRep struct.
func (a *APRep) Marshal() ([]byte, error) {
	b, err := asn1tools.Marshal(*a)
	if err != nil {
		return b, krberror.Errorf(err, krberror.EncodingError, "error marshaling AP_REP")
	}

	b = asn1tools.AddASNAppTag(b, asn1apptag.APREP)

	return b, nil
}

// Unmarshal bytes b into the APRep encrypted part struct.
//
// ASVS v5.0.0-1.5.2 (L2 / FULL): the data is only decoded to this fixed type.
func (a *EncAPRepPart) Unmarshal(b []byte) error {
	_, err := asn1.UnmarshalWithParams(b, a, fmt.Sprintf("application,explicit,tag:%v", asn1apptag.EncAPRepPart))
	if err != nil {
		return krberror.Errorf(err, krberror.EncodingError, "AP_REP unmarshal error")
	}

	return nil
}

// Marshal the APRep encrypted part struct.
func (a *EncAPRepPart) Marshal() ([]byte, error) {
	b, err := asn1tools.Marshal(*a)
	if err != nil {
		return b, krberror.Errorf(err, krberror.EncodingError, "error marshaling EncAPRepPart")
	}

	b = asn1tools.AddASNAppTag(b, asn1apptag.EncAPRepPart)

	return b, nil
}
