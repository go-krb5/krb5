// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package pkinit

import (
	"crypto/sha1" //nolint:gosec // G505: RFC 4556 has no other hash.
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"

	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/types"
)

// What the key derivation of RFC 8636 binds the key to.
type exchange struct {
	client, server krb5PrincipalName
	asReq, pkASRep []byte
}

// The key derivation function octetstring2key of RFC 4556 Section 3.2.3.1. Nothing is appended to the secret, as keys
// aren't reused: https://www.rfc-editor.org/rfc/rfc4556#section-3.2.3.1
//
// RFC4556 §B (INFO / FULL): the test vectors are part of the tests.
// ASVS v5.0.0-11.4.1 (L1 / PARTIAL): this has SHA-1, and is only used when the KDC has nothing else.
func octetStringToKey(secret []byte, etype int32) (types.EncryptionKey, error) {
	return deriveKey(etype, func(n int) []byte {
		h := sha1.New()          //nolint:gosec // G401: RFC 4556 has no other hash.
		h.Write([]byte{byte(n)}) //nolint:gosec // G115: there are at most a few blocks.
		h.Write(secret)

		return h.Sum(nil)
	})
}

// RFC8636 §6 (INFO / FULL): the key is derived from the counter, the secret and OtherInfo, which has the names of the
// client and the ticket granting service, the encryption type, the request and the PA-PK-AS-REP.
// RFC8636 §8 (INFO / FULL): the test vectors are part of the tests.
func (k kdf) key(secret []byte, etype int32, e exchange) (types.EncryptionKey, error) {
	info, err := k.otherInfo(etype, e)
	if err != nil {
		return types.EncryptionKey{}, err
	}

	return deriveKey(etype, func(n int) []byte {
		h := k.hash.New()
		h.Write(binary.BigEndian.AppendUint32(nil, uint32(n)+1)) //nolint:gosec // G115: there are at most a few blocks.
		h.Write(secret)
		h.Write(info)

		return h.Sum(nil)
	})
}

func (k kdf) otherInfo(etype int32, e exchange) ([]byte, error) {
	client, err := e.client.marshal()
	if err != nil {
		return nil, err
	}

	server, err := e.server.marshal()
	if err != nil {
		return nil, err
	}

	public, err := asn1.Marshal(suppPubInfo{EType: etype, ASReq: e.asReq, PKASRep: e.pkASRep})
	if err != nil {
		return nil, err
	}

	return asn1.Marshal(otherInfo{AlgorithmID: pkix.AlgorithmIdentifier{Algorithm: k.oid}, PartyUInfo: client, PartyVInfo: server, SuppPubInfo: public})
}

func deriveKey(etype int32, block func(n int) []byte) (types.EncryptionKey, error) {
	et, err := crypto.GetEType(etype)
	if err != nil {
		return types.EncryptionKey{}, err
	}

	var seed []byte

	size := et.GetKeySeedBitLength() / 8
	for n := 0; len(seed) < size; n++ {
		seed = append(seed, block(n)...)
	}

	return types.EncryptionKey{KeyType: etype, KeyValue: et.RandomToKey(seed[:size])}, nil
}
