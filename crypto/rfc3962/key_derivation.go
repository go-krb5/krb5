// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package rfc3962

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/go-crypt/x/pbkdf2"

	"github.com/go-krb5/krb5/crypto/common"
	"github.com/go-krb5/krb5/crypto/etype"
)

// StringToKey returns a key derived from the string provided according to the definition in RFC 3961.
func StringToKey(secret, salt, s2kparams string, e etype.EType) ([]byte, error) {
	i, err := S2KparamsToIterations(s2kparams)
	if err != nil {
		return nil, err
	}

	return StringToKeyIter(secret, salt, i, e)
}

// StringToPBKDF2 generates an encryption key from a pass phrase and salt string using the PBKDF2 function from PKCS #5 v2.0.
//
// ASVS v5.0.0-11.4.4 (L2 / NONE): ASVS has PBKDF2-HMAC-SHA1 only for legacy use, with 1,300,000 iterations. RFC 3962
// fixes the function and the KDC chooses the iterations.
// RFC3962 §4 (INFO / FULL): PBKDF2 has HMAC-SHA1, as that is the hash function of the encryption types, and gives as
// many octets as the key has.
// RFC3962 §4 (INFO / NONE): the computation cannot be interrupted, which might be wise to permit. At most
// common.MaxS2KIterations are done.
func StringToPBKDF2(secret, salt string, iterations int64, e etype.EType) []byte {
	return pbkdf2.KeyExtended([]byte(secret), []byte(salt), iterations, int64(e.GetKeyByteSize()), e.GetHashFunc())
}

// StringToKeyIter returns a key derived from the string provided according to the definition in RFC 3961.
func StringToKeyIter(secret, salt string, iterations int64, e etype.EType) ([]byte, error) {
	// RFC3962 §4 (INFO / FULL): the key is derived from the output of PBKDF2 with DK and "kerberos".
	tkey := e.RandomToKey(StringToPBKDF2(secret, salt, iterations, e))
	return e.DeriveKey(tkey, []byte("kerberos"))
}

// S2KparamsToIterations converts the string representation of iterations to an integer.
//
// ASVS v5.0.0-2.2.1 (L1 / FULL): the length, encoding and range of the parameter are checked.
func S2KparamsToIterations(s2kparams string) (int64, error) {
	// RFC3962 §4 (INFO / FULL): the parameters are four octets, here in hexadecimal.
	if len(s2kparams) != s2kParamsHexLen {
		return 0, errors.New("invalid s2kparams length")
	}

	b, err := hex.DecodeString(s2kparams)
	if err != nil {
		return 0, errors.New("invalid s2kparams, cannot decode string to bytes")
	}

	// RFC3962 §4 (INFO / FULL): the number is big-endian, and zero means 2^32, which is more than the limit below.
	i := int64(binary.BigEndian.Uint32(b))
	if i == 0 {
		i = s2kParamsZeroIterations
	}

	// ASVS v5.0.0-15.2.2 (L2 / FULL): a number of iterations that would take the client too long is refused.
	if i > common.MaxS2KIterations {
		return 0, fmt.Errorf("s2kparams requests %d iterations, which exceeds the maximum of %d",
			i, common.MaxS2KIterations)
	}

	return i, nil
}
