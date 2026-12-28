// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package spnego

import (
	"errors"
	"fmt"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/asn1tools"
	"github.com/go-krb5/krb5/gssapi"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/types"
)

// mechListMICPayload returns the message a mechListMIC is computed over. RFC 4178 Section 5(a) defines it as "the
// DER encoding of the value of type MechTypeList, which is contained in the mechTypes field of the NegTokenInit",
// and is explicit that "the input message is NOT the DER encoding of the type [0] MechTypeList": the context tag
// the field carries inside the token is not part of what is signed.
func mechListMICPayload(raw []byte, mechTypes []asn1.ObjectIdentifier) ([]byte, error) {
	if len(raw) > 0 {
		return raw, nil
	}

	if len(mechTypes) == 0 {
		return nil, errors.New("cannot compute a mechListMIC over an empty mechanism list")
	}

	b, err := asn1tools.Marshal(mechTypes)
	if err != nil {
		return nil, fmt.Errorf("error marshalling the MechTypeList for the mechListMIC: %w", err)
	}

	return b, nil
}

// newMechListMIC returns the MIC token RFC 4178 Section 5(a) obtains by "invoking GSS_GetMIC()" over the mechanism
// list, which for the Kerberos mechanism is the token described by RFC 4121 Section 4.2.6.1, carrying sequence number
// zero and protected with a key that is not an acceptor subkey.
func newMechListMIC(payload []byte, key types.EncryptionKey, fromAcceptor bool) ([]byte, error) {
	return newSequencedMechListMIC(payload, key, fromAcceptor, false, 0)
}

// newSequencedMechListMIC is newMechListMIC for a MIC that carries the sequence number seq. GSS_GetMIC over an
// established context takes the context's next send sequence number, as MIT krb5 does in k5sealv3.c, so a MIC sent
// over a context the client goes on to protect messages with consumes one. acceptorSubkey reports that key is the
// subkey the acceptor asserted, which RFC 4121 Section 4.2.2 has the token flag.
func newSequencedMechListMIC(payload []byte, key types.EncryptionKey, fromAcceptor, acceptorSubkey bool, seq uint64) ([]byte, error) {
	if gssapi.UsesRFC1964Tokens(key.KeyType) {
		return gssapi.NewRFC1964MIC(payload, key, fromAcceptor, uint32(seq)) //nolint:gosec // G115: RFC 4120 sequence numbers are 32 bits.
	}

	mt := gssapi.MICToken{Payload: payload, SndSeqNum: seq}

	if fromAcceptor {
		mt.Flags |= gssapi.MICTokenFlagSentByAcceptor
	}

	if acceptorSubkey {
		mt.Flags |= gssapi.MICTokenFlagAcceptorSubkey
	}

	if err := mt.SetChecksum(key, micKeyUsage(fromAcceptor)); err != nil {
		return nil, fmt.Errorf("error computing the mechListMIC checksum: %w", err)
	}

	return mt.Marshal()
}

// verifyMechListMIC checks a MIC token against the mechanism list it should protect. Every failure is an error: RFC
// 4178 Section 5 terminates the negotiation for a MIC that does not verify, so there is no partial success to
// report and nothing for a caller to weigh up. acceptorSubkey reports that key is the subkey the acceptor asserted,
// and a MIC whose AcceptorSubkey flag disagrees names a key other than the one it is checked with. The sequence number of
// the MIC is returned.
//
// ASVS v5.0.0-9.1.1, v5.0.0-16.5.3: The list of mechanisms has to have a valid checksum, and everything else is an
// error.
func verifyMechListMIC(mic, payload []byte, key types.EncryptionKey, fromAcceptor, acceptorSubkey bool) (seq uint64, err error) {
	// RFC 1964 tokens have no flag for the key they are protected with.
	if gssapi.UsesRFC1964Tokens(key.KeyType) {
		n, err := gssapi.VerifyRFC1964MIC(mic, payload, key, fromAcceptor)
		if err != nil {
			return 0, fmt.Errorf("the mechListMIC does not verify: %w", err)
		}

		return uint64(n), nil
	}

	var mt gssapi.MICToken

	if err := mt.Unmarshal(mic, fromAcceptor); err != nil {
		return 0, fmt.Errorf("error reading the mechListMIC: %w", err)
	}

	// ASVS v5.0.0-9.1.3: The token has to be made with the key that was agreed.
	if flagged := mt.Flags&gssapi.MICTokenFlagAcceptorSubkey != 0; flagged != acceptorSubkey {
		if acceptorSubkey {
			return 0, errors.New("the mechListMIC is not flagged as protected with the subkey the acceptor asserted")
		}

		return 0, errors.New("the mechListMIC is flagged as protected with an acceptor subkey the acceptor never asserted")
	}

	if len(mt.Checksum) == 0 {
		return 0, errors.New("the mechListMIC carries no checksum")
	}

	mt.Payload = payload

	ok, err := mt.Verify(key, micKeyUsage(fromAcceptor))
	if err != nil {
		return 0, fmt.Errorf("the mechListMIC does not verify: %w", err)
	}

	if !ok {
		return 0, errors.New("the mechListMIC does not verify")
	}

	return mt.SndSeqNum, nil
}

// micKeyUsage returns the key usage RFC 4121 Section 2 assigns to a MIC token from each side of the exchange. It is
// derived from the same argument that sets the acceptor flag in the token header so that the two, which are one
// fact spelled twice, cannot be set inconsistently.
//
// ASVS v5.0.0-9.2.2: Each direction has another key usage, so a token cannot be reflected.
func micKeyUsage(fromAcceptor bool) uint32 {
	if fromAcceptor {
		return keyusage.GSSAPI_ACCEPTOR_SIGN
	}

	return keyusage.GSSAPI_INITIATOR_SIGN
}
