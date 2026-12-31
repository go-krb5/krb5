// SPDX-FileCopyrightText: 2018 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package kadmin

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"

	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
)

// Request message for changing or setting a password.
type Request struct {
	// Version is the protocol version number of the request, which selects the operation the KDC performs. It must
	// be VersionChangePassword or VersionSetPassword.
	Version uint16
	APREQ   messages.APReq
	KRBPriv messages.KRBPriv
}

// Reply message for a password change.
type Reply struct {
	MessageLength int
	Version       int
	APREPLength   int
	APREP         messages.APRep
	KRBPriv       messages.KRBPriv
	KRBError      messages.KRBError
	IsKRBError    bool
	ResultCode    uint16
	Result        string
}

// Marshal a Request into a byte slice.
func (m *Request) Marshal() (b []byte, err error) {
	// ASVS v5.0.0-2.2.1 (L1 / FULL): the version decides whose password is changed, so only the two known ones are
	// sent.
	if m.Version != VersionChangePassword && m.Version != VersionSetPassword {
		return nil, fmt.Errorf("invalid kadmin request protocol version number: %#04x", m.Version)
	}

	b = make([]byte, 2)
	binary.BigEndian.PutUint16(b, m.Version)

	// RFC3244 §2 (INFO / FULL): the request has the version, the length of the AP_REQ, the AP_REQ and the KRB_PRIV, all
	// numbers in big endian order.
	// draft-ietf-cat-kerb-chg-password-02 §2 (INFO / FULL): the request has the version, the length of the AP_REQ, the
	// AP_REQ and the KRB_PRIV, all numbers in big endian order.
	ab, e := m.APREQ.Marshal()
	if e != nil {
		return nil, fmt.Errorf("error marshaling AP_REQ: %v", e)
	}

	// ASVS v5.0.0-1.4.2 (L2 / FULL): the length is checked before it is converted to 16 bits.
	if len(ab) > math.MaxUint16 {
		return nil, errors.New("length of AP_REQ greater then max Uint16 size")
	}

	al := make([]byte, 2)
	binary.BigEndian.PutUint16(al, uint16(len(ab))) //nolint:gosec // G115: checked above.

	b = append(b, al...)
	b = append(b, ab...)

	pb, err := m.KRBPriv.Marshal()
	if err != nil {
		return nil, fmt.Errorf("error marshaling KRB_Priv: %w", err)
	}

	b = append(b, pb...)

	// ASVS v5.0.0-1.4.2 (L2 / FULL): the length is checked before it is converted to 16 bits.
	if len(b)+2 > math.MaxUint16 {
		return nil, errors.New("length of message greater then max Uint16 size")
	}

	ml := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(b)), uint16(len(b)+2)) //nolint:gosec // G115: checked above.

	b = append(ml, b...)

	return b, nil
}

// Unmarshal a byte slice into a Reply.
func (m *Reply) Unmarshal(b []byte) error {
	// ASVS v5.0.0-1.4.1 (L2 / FULL): the reply has to be long enough for its header before that is read.
	if len(b) < replyHeaderLen {
		return fmt.Errorf("kadmin reply is %d bytes, shorter than its %d byte header", len(b), replyHeaderLen)
	}

	m.MessageLength = int(binary.BigEndian.Uint16(b[0:2]))

	m.Version = int(binary.BigEndian.Uint16(b[2:4]))
	// RFC3244 §2 (INFO / PARTIAL): the version of a reply has to be 1. A server for RFC 3244 sends a KRB-ERROR without
	// this header, which is refused here as a wrong version, so the error is lost.
	if m.Version != 1 {
		return fmt.Errorf("kadmin reply has incorrect protocol version number: %d", m.Version)
	}

	m.APREPLength = int(binary.BigEndian.Uint16(b[4:6]))

	// ASVS v5.0.0-1.4.1 (L2 / FULL): the lengths in the reply are checked against the data received before it is
	// sliced.
	// ASVS v5.0.0-2.2.3 (L2 / FULL): the lengths in the reply have to be consistent with each other.
	if m.MessageLength < replyHeaderLen || m.MessageLength > len(b) {
		return fmt.Errorf("kadmin reply declares a message length of %d, which is not between %d and the %d bytes received",
			m.MessageLength, replyHeaderLen, len(b))
	}

	if replyHeaderLen+m.APREPLength > m.MessageLength {
		return fmt.Errorf("kadmin reply declares an AP_REP of %d bytes, which does not fit within its %d byte message",
			m.APREPLength, m.MessageLength)
	}

	if m.APREPLength != 0 {
		// draft-ietf-cat-kerb-chg-password-02 §5 (INFO / PARTIAL): the AP_REP is decoded but not verified. The server
		// is authenticated all the same, as the result is encrypted with the subkey, which only it can have read.
		err := m.APREP.Unmarshal(b[6 : 6+m.APREPLength])
		if err != nil {
			return err
		}

		err = m.KRBPriv.Unmarshal(b[6+m.APREPLength : m.MessageLength])
		if err != nil {
			return err
		}
	} else {
		// RFC3244 §2 (INFO / FULL): a length of zero means that a KRB-ERROR follows, with the result in its e-data.
		// draft-ietf-cat-kerb-chg-password-02 §3 (INFO / FULL): a length of zero means that a KRB-ERROR follows, with
		// the result in its e-data.
		m.IsKRBError = true

		// The error from unmarshalling is discarded because the reply being a KRB-ERROR is itself the outcome:
		// Decrypt returns m.KRBError to the caller whether or not its contents could be read.
		_ = m.KRBError.Unmarshal(b[replyHeaderLen:m.MessageLength])

		// EData is attacker supplied and need not carry a result code. When it does not, ResultCode and Result
		// are left unset rather than defaulted, and Decrypt still reports the KRB-ERROR.
		if c, r, err := parseResponse(m.KRBError.EData); err == nil {
			m.ResultCode, m.Result = c, r
		}
	}

	return nil
}

// ASVS v5.0.0-16.5.3 (L2 / FULL): a reply without a result code is an error rather than a success.
func parseResponse(b []byte) (c uint16, s string, err error) {
	if len(b) < resultCodeLen {
		return 0, "", fmt.Errorf("kadmin response is %d bytes, too short to carry its %d byte result code",
			len(b), resultCodeLen)
	}

	return binary.BigEndian.Uint16(b[:resultCodeLen]), string(b[resultCodeLen:]), nil
}

// Decrypt the encrypted part of the KRBError within the change password Reply.
func (m *Reply) Decrypt(key types.EncryptionKey) error {
	if m.IsKRBError {
		// draft-ietf-cat-kerb-chg-password-02 §3 (INFO / PARTIAL): the error does not have the result code and text of
		// its e-data, which are only in the fields of the reply.
		return m.KRBError
	}

	// ASVS v5.0.0-12.3.5 (L3 / PARTIAL): the result has to be encrypted with the key sent in this request, which only
	// the server of the ticket can read. A KRB-ERROR isn't protected, and is returned as an error.
	// RFC4120 §3.5.2 (MUST / NONE): the addresses of the reply are not verified. A reply to an earlier request is still
	// refused, as each request has a new subkey.
	err := m.KRBPriv.DecryptEncPart(key)
	if err != nil {
		return err
	}

	if m.ResultCode, m.Result, err = parseResponse(m.KRBPriv.DecryptedEncPart.UserData); err != nil {
		return err
	}

	return nil
}
