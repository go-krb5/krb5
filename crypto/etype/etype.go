// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package etype

import "hash"

// EType is the interface defining the Encryption Type.
//
// ASVS v5.0.0-11.2.2 (L2 / FULL): every algorithm is used through this interface, so that ciphers, hashes, MACs and key
// lengths can be replaced.
// RFC3961 §3 (INFO / FULL): the interface has the parameters and the functions of an encryption type, except for the
// pseudo-random function, which is crypto.PseudoRandom.
// RFC3961 §5.2 (INFO / FULL): it has the parameters of the simplified profile too.
// RFC3961 §7 (INFO / PARTIAL): applications can use the functions that Kerberos uses, but cannot carry the cipher state
// over.
type EType interface {
	GetETypeID() int32
	// RFC3961 §3 (MUST / FULL): every encryption type names the checksum type to use with it.
	GetHashID() int32
	GetKeyByteSize() int
	GetKeySeedBitLength() int
	GetDefaultStringToKeyParams() string
	StringToKey(string, salt, s2kparams string) ([]byte, error)
	RandomToKey(b []byte) []byte
	GetHMACBitLength() int
	GetMessageBlockByteSize() int
	EncryptData(key, data []byte) ([]byte, []byte, error)
	// RFC3961 §3 (INFO / PARTIAL): the new cipher state is returned, but none can be given, so that every message
	// starts from the initial state.
	EncryptMessage(key, message []byte, usage uint32) ([]byte, []byte, error)
	DecryptData(key, data []byte) ([]byte, error)
	// RFC3961 §3 (INFO / PARTIAL): no cipher state can be given, and the new one is not returned.
	DecryptMessage(key, ciphertext []byte, usage uint32) ([]byte, error)
	GetCypherBlockBitLength() int
	GetConfounderByteSize() int
	DeriveKey(protocolKey, usage []byte) ([]byte, error)
	DeriveRandom(protocolKey, usage []byte) ([]byte, error)
	VerifyIntegrity(protocolKey, ct, pt []byte, usage uint32) bool
	GetChecksumHash(protocolKey, data []byte, usage uint32) ([]byte, error)
	VerifyChecksum(protocolKey, data, chksum []byte, usage uint32) bool
	GetHashFunc() func() hash.Hash
}
