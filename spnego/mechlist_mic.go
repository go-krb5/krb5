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

func newMechListMIC(payload []byte, key types.EncryptionKey, fromAcceptor bool) ([]byte, error) {
	return newSequencedMechListMIC(payload, key, fromAcceptor, false, 0)
}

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

// ASVS v5.0.0-9.2.2: Each direction has another key usage, so a token cannot be reflected.
func micKeyUsage(fromAcceptor bool) uint32 {
	if fromAcceptor {
		return keyusage.GSSAPI_ACCEPTOR_SIGN
	}

	return keyusage.GSSAPI_INITIATOR_SIGN
}
