// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package rfc8009

import (
	"bytes"
	"crypto/hmac"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"

	"golang.org/x/crypto/pbkdf2"

	"github.com/go-krb5/krb5/crypto/common"
	"github.com/go-krb5/krb5/crypto/etype"
)

// DeriveRandom for key derivation as defined in RFC 8009.
func DeriveRandom(protocolKey, usage []byte, e etype.EType) ([]byte, error) {
	h := e.GetHashFunc()()
	// RFC8009 §5 (INFO / FULL): the pseudo-random function has the label "prf", the input as the context, and the
	// length of the hash.
	return KDF_HMAC_SHA2(protocolKey, []byte(prfLabel), usage, h.Size()*8, e), nil
}

// DeriveKey derives a key from the protocol key based on the usage and the etype's specific methods.
//
// https://tools.ietf.org/html/rfc8009#section-5
func DeriveKey(protocolKey, label []byte, e etype.EType) []byte {
	// RFC8009 §5 (INFO / FULL): Kc and Ki have 128 or 192 bits, and Ke has the length of the AES key.
	kl := e.GetHMACBitLength()
	if isKeyLengthLabel(label) {
		kl = e.GetKeySeedBitLength()
	}

	return e.RandomToKey(KDF_HMAC_SHA2(protocolKey, label, nil, kl, e))
}

func isKeyLengthLabel(label []byte) bool {
	if bytes.Equal(label, []byte(kerberosLabel)) {
		return true
	}

	return len(label) > 0 && label[len(label)-1] == labelSuffixKe
}

// RandomToKey returns a key from the bytes provided according to the definition in RFC 8009.
func RandomToKey(b []byte) []byte {
	// RFC8009 §5 (INFO / FULL): the random octets are the key.
	return b
}

// StringToKey returns a key derived from the string provided according to the definition in RFC 8009.
func StringToKey(secret, salt, s2kparams string, e etype.EType) ([]byte, error) {
	i, err := S2KparamsToIterations(s2kparams)
	if err != nil {
		return nil, err
	}

	return StringToKeyIter(secret, salt, i, e)
}

// StringToKeyIter returns a key derived from the string provided according to the definition in RFC 8009.
func StringToKeyIter(secret, salt string, iterations int, e etype.EType) ([]byte, error) {
	// RFC8009 §4 (INFO / FULL): the key is derived from the output of PBKDF2 with "kerberos".
	tkey := e.RandomToKey(StringToPBKDF2(secret, salt, iterations, e))
	return e.DeriveKey(tkey, []byte("kerberos"))
}

// StringToPBKDF2 generates an encryption key from a pass phrase and salt string using the PBKDF2 function from PKCS #5 v2.0.
//
// ASVS v5.0.0-11.2.1 (L2 / FULL): PBKDF2 is that of golang.org/x/crypto.
// ASVS v5.0.0-11.4.4 (L2 / PARTIAL): the function is approved, but ASVS has 600,000 iterations with HMAC-SHA256. The
// KDC chooses them, and the default of RFC 8009 is 32768.
// RFC8009 §4 (INFO / FULL): PBKDF2 has the hash function of the encryption type, SHA-256 or SHA-384, and gives as many
// octets as the AES key has.
func StringToPBKDF2(secret, salt string, iterations int, e etype.EType) []byte {
	return pbkdf2.Key([]byte(secret), []byte(salt), iterations, e.GetKeyByteSize(), e.GetHashFunc())
}

// KDF_HMAC_SHA2 key derivation: https://tools.ietf.org/html/rfc8009#section-3
//
// ASVS v5.0.0-11.4.1 (L1 / FULL): keys are derived with SHA-256 or SHA-384.
// RFC8009 §3 (INFO / FULL): the HMAC is of the counter 1, the label, a zero octet, the context if there is one, and the
// length in bits.
func KDF_HMAC_SHA2(protocolKey, label, context []byte, kl int, e etype.EType) []byte {
	//k: Length in bits of the key to be outputted, expressed in big-endian binary representation in 4 bytes.
	k := make([]byte, 4)
	binary.BigEndian.PutUint32(k, uint32(kl)) //nolint:gosec // G115: the length of a key in bits.

	c := make([]byte, 4)
	binary.BigEndian.PutUint32(c, uint32(1))
	c = append(c, label...)

	c = append(c, byte(0))
	if len(context) > 0 {
		c = append(c, context...)
	}

	c = append(c, k...)

	mac := hmac.New(e.GetHashFunc(), protocolKey)
	mac.Write(c)

	// RFC8009 §3 (INFO / PARTIAL): the length may be at most that of the hash. A longer one causes a panic rather than
	// an error, but this library never asks for one.
	return mac.Sum(nil)[:(kl / 8)]
}

// GetSaltP returns the salt value based on the etype name: https://tools.ietf.org/html/rfc8009#section-4
//
// RFC8009 §4 (INFO / FULL): a zero octet is between the name of the encryption type and the salt.
func GetSaltP(salt, ename string) string {
	b := []byte(ename)
	b = append(b, byte(0))
	b = append(b, []byte(salt)...)

	return string(b)
}

// S2KparamsToIterations converts the string representation of iterations to an integer for RFC 8009.
//
// ASVS v5.0.0-2.2.1 (L1 / FULL): the length, encoding and range of the parameter are checked.
func S2KparamsToIterations(s2kparams string) (int, error) {
	// RFC8009 §4 (INFO / FULL): the parameters are four octets, big-endian, as in RFC 3962.
	if len(s2kparams) != s2kParamsHexLen {
		return 0, errors.New("invalid s2kparams length")
	}

	b, err := hex.DecodeString(s2kparams)
	if err != nil {
		return 0, errors.New("invalid s2kparams, cannot decode string to bytes")
	}

	i := int64(binary.BigEndian.Uint32(b))
	if i == 0 {
		i = s2kParamsZeroIterations
	}

	// ASVS v5.0.0-15.2.2 (L2 / FULL): a number of iterations that would take the client too long is refused.
	if i > common.MaxS2KIterations {
		return 0, fmt.Errorf("s2kparams requests %d iterations, which exceeds the maximum of %d",
			i, common.MaxS2KIterations)
	}

	return int(i), nil
}
