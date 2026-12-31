// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package rfc6803

import (
	"encoding/binary"
	"fmt"

	"golang.org/x/crypto/pbkdf2"

	"github.com/go-krb5/krb5/crypto/etype"
	"github.com/go-krb5/krb5/crypto/internal/camellia"
	"github.com/go-krb5/krb5/crypto/internal/cmac"
	"github.com/go-krb5/krb5/crypto/rfc3962"
)

// DeriveKey derives a key from the protocol key with KDF-FEEDBACK-CMAC, which has the feedback mode of NIST SP 800-108:
// https://www.rfc-editor.org/rfc/rfc6803#section-3
//
//	K(0) = zeros
//	K(i) = CMAC(key, K(i-1) | i | constant | 0x00 | k)
//
// RFC6803 §3 (INFO / FULL): this is the function KDF-FEEDBACK-CMAC. The counter and the length of the key are four
// octets, big-endian.
func DeriveKey(protocolKey, constant []byte, e etype.EType) ([]byte, error) {
	mac, err := newCMAC(protocolKey, e)
	if err != nil {
		return nil, err
	}

	size := e.GetKeyByteSize()
	key := make([]byte, 0, size+cmac.Size)
	k := make([]byte, cmac.Size)

	for i := uint32(1); len(key) < size; i++ {
		m := binary.BigEndian.AppendUint32(k, i)
		m = append(m, constant...)
		m = append(m, 0)
		m = binary.BigEndian.AppendUint32(m, uint32(e.GetKeySeedBitLength())) //nolint:gosec // G115: the length of a key in bits.

		k = mac.MAC(m)
		key = append(key, k...)
	}

	return e.RandomToKey(key[:size]), nil
}

// DeriveRandom is the pseudo-random function: https://www.rfc-editor.org/rfc/rfc6803#section-6
//
//	Kp = KDF-FEEDBACK-CMAC(protocol-key, "prf")
//	PRF = CMAC(Kp, octet-string)
//
// RFC6803 §6 (INFO / FULL): the pseudo-random function is the CMAC of the input with a key derived with "prf".
func DeriveRandom(protocolKey, b []byte, e etype.EType) ([]byte, error) {
	return getMAC(protocolKey, []byte(prfLabel), b, e)
}

// RandomToKey returns a key from the bytes provided according to the definition in RFC 6803.
func RandomToKey(b []byte) []byte {
	// RFC6803 §6 (INFO / FULL): the random octets are the key.
	return b
}

// StringToKey returns a key derived from the string provided: https://www.rfc-editor.org/rfc/rfc6803#section-4
//
// The salt must have the name of the encryption type in front, see rfc8009.GetSaltP.
//
// ASVS v5.0.0-11.4.1 (L1 / NONE): RFC 6803 fixes PBKDF2 with HMAC-SHA1, and SHA-1 isn't approved to derive keys.
// ASVS v5.0.0-11.4.4 (L2 / NONE): ASVS has PBKDF2-HMAC-SHA1 only for legacy use, with 1,300,000 iterations. The KDC
// chooses them, and the default is 32768.
func StringToKey(secret, salt, s2kparams string, e etype.EType) ([]byte, error) {
	i, err := rfc3962.S2KparamsToIterations(s2kparams)
	if err != nil {
		return nil, err
	}

	// RFC6803 §4 (INFO / FULL): the key is derived from the output of PBKDF2 with HMAC-SHA1, using the function of
	// section 3 and "kerberos".
	tkey := e.RandomToKey(pbkdf2.Key([]byte(secret), []byte(salt), int(i), e.GetKeyByteSize(), e.GetHashFunc()))

	return e.DeriveKey(tkey, []byte(kerberosLabel))
}

func newCMAC(key []byte, e etype.EType) (*cmac.CMAC, error) {
	if len(key) != e.GetKeyByteSize() {
		return nil, fmt.Errorf("incorrect keysize: expected: %v actual: %v", e.GetKeyByteSize(), len(key))
	}

	b, err := camellia.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("error creating cipher: %w", err)
	}

	// RFC6803 §5 (INFO / FULL): the block cipher of CMAC is Camellia with the size of the key.
	return cmac.New(b), nil
}

func getMAC(protocolKey, constant, b []byte, e etype.EType) ([]byte, error) {
	k, err := e.DeriveKey(protocolKey, constant)
	if err != nil {
		return nil, fmt.Errorf("error deriving key: %w", err)
	}

	mac, err := newCMAC(k, e)
	if err != nil {
		return nil, err
	}

	return mac.MAC(b), nil
}
