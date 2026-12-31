// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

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
// ASVS v5.0.0-6.2.8 (L1 / FULL): the password is used exactly as given, with no truncation or change of case.
// ASVS v5.0.0-6.2.9 (L2 / FULL): the password can have any length.
func GetKeyFromPassword(passwd string, cname types.PrincipalName, realm string, etypeID int32, pas types.PADataSequence) (types.EncryptionKey, etype.EType, error) { //nolint:gocyclo // One case per type of pre-authentication data.
	var key types.EncryptionKey

	// ASVS v5.0.0-9.1.2 (L1 / FULL): an encryption type that isn't registered is refused.
	et, err := GetEType(etypeID)
	if err != nil {
		return key, et, fmt.Errorf("error getting encryption type: %w", err)
	}

	var (
		salt string
		sk2p string
		paID int32
	)

	// RFC4120 §5.2.7.5 (INFO / FULL): ETYPE-INFO2 is preferred over ETYPE-INFO, and that over PW-SALT, in whatever
	// order they are.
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
			// ASVS v5.0.0-9.1.2 (L1 / PARTIAL): when the KDC doesn't list the type asked for, any registered type it
			// lists is used. The permitted_enctypes setting isn't checked, and only crypto.DeleteEType limits this.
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

			// ASVS v5.0.0-9.1.2 (L1 / PARTIAL): when the KDC doesn't list the type asked for, any registered type it
			// lists is used. The permitted_enctypes setting isn't checked, and only crypto.DeleteEType limits this.
			i := selectETypeInfo(et2.ETypes(), etypeID)
			if i < 0 {
				continue
			}

			// An earlier entry can have set another encryption type, which must not be used with this salt.
			if et, err = GetEType(et2[i].EType); err != nil {
				return key, et, fmt.Errorf("error getting encryption type: %w", err)
			}

			sk2p = ""

			// RFC3961 §6.3.1 (INFO / PARTIAL): parameters for triple DES are refused if they have four octets, but
			// ignored if they have another length.
			// RFC3962 §4 (INFO / PARTIAL): parameters that do not have four octets are ignored, and the default is
			// used.
			if len(et2[i].S2KParams) == 4 {
				sk2p = hex.EncodeToString(et2[i].S2KParams)
			}

			// RFC8009 §8.1 (INFO / FULL): the salt of the KDC is used as it is, so it can have a random part.
			salt = et2[i].Salt
			paID = pa.PADataType
		}
	}

	if salt == "" {
		salt = cname.GetSalt(realm)
	}

	if sk2p == "" {
		// ASVS v5.0.0-11.4.4 (L2 / PARTIAL): PBKDF2 is used, but without parameters from the KDC it has the defaults of
		// the RFCs, 4096 or 32768 iterations, where ASVS has 600,000 or more. The KDC has to use the same number, so
		// the client cannot raise it alone.
		// RFC3961 §3 (SHOULD / FULL): the default of the encryption type is used if the KDC gives no parameters.
		sk2p = et.GetDefaultStringToKeyParams()
	}

	// RFC3961 §3 (MUST / PARTIAL): the password has to be UTF-8. It is not converted and, except for RC4, not checked,
	// so that one in another encoding gives another key.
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
// ASVS v5.0.0-11.3.3 (L2 / FULL): EncryptMessage of every encryption type adds a keyed integrity hash.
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
// ASVS v5.0.0-11.2.5 (L3 / FULL): every failure is an error and no plaintext is returned with it.
// ASVS v5.0.0-11.3.3 (L2 / FULL): the integrity hash is verified before the plaintext is returned.
func DecryptMessage(ciphertext []byte, key types.EncryptionKey, usage uint32) ([]byte, error) {
	et, err := GetEType(key.KeyType)
	if err != nil {
		return []byte{}, fmt.Errorf("error decrypting: %w", err)
	}

	// RFC4120 §3.2.3 (MUST / FULL): every encryption type detects a modified ciphertext.
	b, err := et.DecryptMessage(key.KeyValue, ciphertext, usage)
	if err != nil {
		return nil, fmt.Errorf("error decrypting: %w", err)
	}

	return b, nil
}
