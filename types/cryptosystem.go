// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package types

import (
	"crypto/rand"
	"fmt"
	"io"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/asn1tools"
	"github.com/go-krb5/krb5/crypto/etype"
)

// Reference: https://www.ietf.org/rfc/rfc4120.txt
// Section: 5.2.9.

// EncryptedData implements RFC 4120 type: https://tools.ietf.org/html/rfc4120#section-5.2.9
//
// RFC4120 §5.2.9 (INFO / FULL): the version number of the key is optional, and only written for the long-term keys of
// principals.
type EncryptedData struct {
	EType  int32  `asn1:"explicit,tag:0"`
	KVNO   int    `asn1:"explicit,optional,tag:1"`
	Cipher []byte `asn1:"explicit,tag:2"`
}

// EncryptionKey implements RFC 4120 type: https://tools.ietf.org/html/rfc4120#section-5.2.9
// AKA KeyBlock.
type EncryptionKey struct {
	KeyType int32 `asn1:"explicit,tag:0"`
	// ASVS v5.0.0-14.2.6 (L3 / FULL): the value of the key is left out of JSON.
	KeyValue []byte `asn1:"explicit,tag:1" json:"-"`
}

// String describes the key without its value, so that it isn't printed by accident.
func (a EncryptionKey) String() string {
	return fmt.Sprintf("encryption key of type %d with %d octets", a.KeyType, len(a.KeyValue))
}

// Format writes String for every verb, as those for numbers would print the value of the key otherwise.
//
// ASVS v5.0.0-16.2.5 (L2 / PARTIAL): formatting a key, such as for a log, doesn't print its value. The fmt package can't
// call this for an unexported field, so formatting a struct which has the key in one prints it.
func (a EncryptionKey) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, a.String())
}

// Checksum implements RFC 4120 type: https://tools.ietf.org/html/rfc4120#section-5.2.9
type Checksum struct {
	CksumType int32  `asn1:"explicit,tag:0"`
	Checksum  []byte `asn1:"explicit,tag:1"`
}

// Unmarshal bytes into the EncryptedData.
//
// ASVS v5.0.0-1.5.2 (L2 / FULL): the data is only decoded to this fixed type.
func (a *EncryptedData) Unmarshal(b []byte) error {
	_, err := asn1.Unmarshal(b, a, asn1.WithUnmarshalAllowTypeGeneralString(true))
	return err
}

// Marshal the EncryptedData.
func (a *EncryptedData) Marshal() ([]byte, error) {
	edb, err := asn1tools.Marshal(*a)
	if err != nil {
		return edb, err
	}

	return edb, nil
}

// Unmarshal bytes into the EncryptionKey.
//
// ASVS v5.0.0-1.5.2 (L2 / FULL): the data is only decoded to this fixed type.
func (a *EncryptionKey) Unmarshal(b []byte) error {
	_, err := asn1.Unmarshal(b, a, asn1.WithUnmarshalAllowTypeGeneralString(true))
	return err
}

// Unmarshal bytes into the Checksum.
//
// ASVS v5.0.0-1.5.2 (L2 / FULL): the data is only decoded to this fixed type.
func (a *Checksum) Unmarshal(b []byte) error {
	_, err := asn1.Unmarshal(b, a, asn1.WithUnmarshalAllowTypeGeneralString(true))
	return err
}

// GenerateEncryptionKey creates a new EncryptionKey with a random key value.
func GenerateEncryptionKey(etype etype.EType) (EncryptionKey, error) {
	k := EncryptionKey{
		KeyType: etype.GetETypeID(),
	}
	b := make([]byte, etype.GetKeyByteSize())

	// ASVS v5.0.0-11.5.1 (L2 / FULL): the key is from crypto/rand, with the full size of the key.
	// ASVS v5.0.0-11.6.1 (L2 / PARTIAL): a random value is all that the key of most encryption types needs. Those of
	// triple DES don't get their parity here, nor a check for weak keys.
	// RFC3961 §3 (MUST / PARTIAL): keys have to be generated in the format of the encryption type. The random octets
	// are taken as the key without random-to-key, which only makes a difference for triple DES.
	// RFC3961 §6.2 (MUST / NONE): a triple DES key generated here is not checked for weak keys.
	// RFC3961 §6.3 (INFO / NONE): a triple DES key generated here does not have the parity bits.
	// RFC4493 §3 (MUST / FULL): the key that those for CMAC are derived from is random.
	_, err := rand.Read(b)
	if err != nil {
		return k, err
	}

	k.KeyValue = b

	return k, nil
}
