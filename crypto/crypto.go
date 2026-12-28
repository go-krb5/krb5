// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package crypto implements cryptographic functions for Kerberos 5 implementation.
package crypto

import (
	"encoding/hex"
	"fmt"
	"slices"

	"github.com/go-krb5/krb5/crypto/etype"
	"github.com/go-krb5/krb5/iana/patype"
	"github.com/go-krb5/krb5/types"
)

// GetKeyFromPassword generates an encryption key from the principal's password.
//
// The key is of the encryption type etypeID, unless the ETYPE-INFO2 or ETYPE-INFO in pas has no entry for it. It is then
// of the first type listed there that is supported, which the key and the EType returned both say.
//
// ASVS v5.0.0-6.2.8, v5.0.0-6.2.9: The password is used exactly as given, with no truncation, case change or maximum
// length.
func GetKeyFromPassword(passwd string, cname types.PrincipalName, realm string, etypeID int32, pas types.PADataSequence) (types.EncryptionKey, etype.EType, error) {
	var key types.EncryptionKey

	// ASVS v5.0.0-9.1.2: Only algorithms on an allowlist may be used, so an encryption type that is not in the registry
	// is refused.
	et, err := GetEType(etypeID)
	if err != nil {
		return key, et, fmt.Errorf("error getting encryption type: %w", err)
	}

	var (
		salt string
		sk2p string
		paID int32
	)

	for _, pa := range pas {
		switch pa.PADataType {
		case patype.PA_PW_SALT:
			if paID > pa.PADataType {
				continue
			}

			salt = string(pa.PADataValue)
			paID = pa.PADataType
		case patype.PA_ETYPE_INFO:
			if paID > pa.PADataType {
				continue
			}

			var eti types.ETypeInfo

			if err = eti.Unmarshal(pa.PADataValue); err != nil {
				return key, et, fmt.Errorf("error unmarshaling PA Data to PA-ETYPE-INFO2: %w", err)
			}

			// ETYPE-INFO is a SEQUENCE OF and reaches here from an unauthenticated KRB-ERROR, so an empty one
			// decodes to no entries rather than to an error. The entry for the encryption type asked for is taken,
			// since each has a salt of its own, or else the first one this library supports.
			//
			// MISS ASVS v5.0.0-9.1.2: The algorithm should come from an allowlist for the context. When the KDC doesn't
			// list the type asked for, any registered type it lists is used instead, and permitted_enctypes is not
			// consulted.
			i := selectETypeInfo(eti.ETypes(), etypeID)
			if i < 0 {
				continue
			}

			// An earlier entry can have set another encryption type, which must not be used with this salt.
			if et, err = GetEType(eti[i].EType); err != nil {
				return key, et, fmt.Errorf("error getting encryption type: %w", err)
			}

			salt = string(eti[i].Salt)
			paID = pa.PADataType
		case patype.PA_ETYPE_INFO2:
			if paID > pa.PADataType {
				continue
			}

			var et2 types.ETypeInfo2

			if err = et2.Unmarshal(pa.PADataValue); err != nil {
				return key, et, fmt.Errorf("error unmarshalling PA Data to PA-ETYPE-INFO2: %w", err)
			}

			// MISS ASVS v5.0.0-9.1.2: The algorithm should come from an allowlist for the context. When the KDC doesn't
			// list the type asked for, any registered type it lists is used instead, and permitted_enctypes is not
			// consulted.
			i := selectETypeInfo(et2.ETypes(), etypeID)
			if i < 0 {
				continue
			}

			// An earlier entry can have set another encryption type, which must not be used with this salt.
			if et, err = GetEType(et2[i].EType); err != nil {
				return key, et, fmt.Errorf("error getting encryption type: %w", err)
			}

			sk2p = ""

			if len(et2[i].S2KParams) == 4 {
				sk2p = hex.EncodeToString(et2[i].S2KParams)
			}

			salt = et2[i].Salt
			paID = pa.PADataType
		}
	}

	if salt == "" {
		salt = cname.GetSalt(realm)
	}

	if sk2p == "" {
		// UNAVOIDABLE MISS ASVS v5.0.0-11.4.4: Key stretching has to use current parameters. Without parameters from
		// the KDC the defaults of the RFCs apply, 4096 or 32768 iterations, where ASVS asks for 600,000 or more. The
		// KDC and the client have to agree on them, so the client cannot raise them alone.
		sk2p = et.GetDefaultStringToKeyParams()
	}

	k, err := et.StringToKey(passwd, salt, sk2p)
	if err != nil {
		return key, et, fmt.Errorf("error deriving key from string: %+v", err)
	}

	key = types.EncryptionKey{
		KeyType:  et.GetETypeID(),
		KeyValue: k,
	}

	return key, et, nil
}

// selectETypeInfo returns the index in ids, those of the entries of an ETYPE-INFO or ETYPE-INFO2, of the encryption type
// wanted, or failing that of the first one that is registered. It is -1 when there is neither.
func selectETypeInfo(ids []int32, wanted int32) int {
	if i := slices.Index(ids, wanted); i >= 0 {
		return i
	}

	return slices.IndexFunc(ids, func(id int32) bool {
		_, err := GetEType(id)

		return err == nil
	})
}

// GetEncryptedData encrypts the data provided and returns and EncryptedData type.
//
// The usage must be one of the key usage numbers RFC 4120 Section 7.5.1 assigns. Zero is not among them, and this
// previously promised to encrypt with the key undivided, which is not a Kerberos operation and was never
// implemented: it produced an empty derived key and an error about the key size.
//
// ASVS v5.0.0-11.3.3: Encrypted data is protected against modification, as EncryptMessage of every encryption type adds
// a keyed integrity hash.
func GetEncryptedData(plainBytes []byte, key types.EncryptionKey, usage uint32, kvno int) (types.EncryptedData, error) {
	var ed types.EncryptedData

	et, err := GetEType(key.KeyType)
	if err != nil {
		return ed, fmt.Errorf("error getting etype: %w", err)
	}

	_, b, err := et.EncryptMessage(key.KeyValue, plainBytes, usage)
	if err != nil {
		return ed, err
	}

	ed = types.EncryptedData{
		EType:  key.KeyType,
		Cipher: b,
		KVNO:   kvno,
	}

	return ed, nil
}

// DecryptEncPart decrypts the EncryptedData.
func DecryptEncPart(ed types.EncryptedData, key types.EncryptionKey, usage uint32) ([]byte, error) {
	return DecryptMessage(ed.Cipher, key, usage)
}

// DecryptMessage decrypts the ciphertext and verifies the integrity.
//
// ASVS v5.0.0-11.2.5, v5.0.0-11.3.3: The integrity of the ciphertext is verified, and no plaintext is returned when
// that fails.
func DecryptMessage(ciphertext []byte, key types.EncryptionKey, usage uint32) ([]byte, error) {
	et, err := GetEType(key.KeyType)
	if err != nil {
		return []byte{}, fmt.Errorf("error decrypting: %w", err)
	}

	b, err := et.DecryptMessage(key.KeyValue, ciphertext, usage)
	if err != nil {
		return nil, fmt.Errorf("error decrypting: %w", err)
	}

	return b, nil
}
