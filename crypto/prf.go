// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"crypto/subtle"
	"fmt"
	"math"
	"slices"

	"github.com/go-krb5/krb5/crypto/rfc3961"
	"github.com/go-krb5/krb5/crypto/rfc4757"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/types"
)

// PseudoRandom is the pseudo-random function that each encryption type defines, which RFC 3961 Section 3 introduces and
// protocols such as RFC 4402 and RFC 6113 derive keys with: https://www.rfc-editor.org/rfc/rfc3961#section-3
//
// RFC3961 §3 (INFO / FULL): every encryption type of this library has a pseudo-random function.
//
// RFC7802 §3 (MUST / NONE): GSS_Pseudo_random isn't implemented. This is only the function that its PRF+ is made of.
func PseudoRandom(key types.EncryptionKey, input []byte) ([]byte, error) {
	// ASVS v5.0.0-9.1.2 (L1 / FULL): an encryption type that isn't registered is refused.
	et, err := GetEType(key.KeyType)
	if err != nil {
		return nil, fmt.Errorf("error getting encryption type: %w", err)
	}

	// ASVS v5.0.0-11.2.3 (L2 / FULL): a key that is shorter than that of its encryption type is refused.
	if n := et.GetKeyByteSize(); len(key.KeyValue) != n {
		return nil, fmt.Errorf("the key is %d octets long, where encryption type %d has %d", len(key.KeyValue), key.KeyType, n)
	}

	switch key.KeyType {
	case etypeID.RC4_HMAC:
		return rfc4757.PseudoRandom(key.KeyValue, input), nil
	case etypeID.AES128_CTS_HMAC_SHA256_128, etypeID.AES256_CTS_HMAC_SHA384_192,
		etypeID.CAMELLIA128_CTS_CMAC, etypeID.CAMELLIA256_CTS_CMAC:
		return et.DeriveRandom(key.KeyValue, input)
	default:
		return rfc3961.PseudoRandom(key.KeyValue, input, et)
	}
}

// PRFPlus is the function PRF+ of RFC 6113 Section 5.1, which makes size octets from a key and shared information:
// https://www.rfc-editor.org/rfc/rfc6113#section-5.1
func PRFPlus(key types.EncryptionKey, sharedInfo []byte, size int) ([]byte, error) {
	var out []byte

	// RFC6113 §5.1 (INFO / FULL): the counter is one octet that starts at 1, and what is not needed is removed from the
	// end.
	for n := 1; len(out) < size; n++ {
		if n > math.MaxUint8 {
			return nil, fmt.Errorf("%d octets are more than PRF+ can make with a key of encryption type %d", size, key.KeyType)
		}

		b, err := PseudoRandom(key, slices.Concat([]byte{byte(n)}, sharedInfo))
		if err != nil {
			return nil, err
		}

		out = append(out, b...)
	}

	return out[:size], nil
}

// CombineKeys is the function KRB-FX-CF2 of RFC 6113 Section 5.1, which makes one key from two. They can be of different
// encryption types, and the result has that of the first. The two peppers have to be distinct:
// https://www.rfc-editor.org/rfc/rfc6113#section-5.1
func CombineKeys(k1, k2 types.EncryptionKey, pepper1, pepper2 string) (types.EncryptionKey, error) {
	et, err := GetEType(k1.KeyType)
	if err != nil {
		return types.EncryptionKey{}, fmt.Errorf("error getting encryption type: %w", err)
	}

	// The input of random-to-key, which is shorter than the key for triple DES.
	size := et.GetKeySeedBitLength() / 8

	// RFC6113 §5.1 (INFO / PARTIAL): KRB-FX-CF2 is here. KRB-FX-CF1, which only joins two passwords, is not.
	// RFC8062 §7.1 (INFO / FULL): these are PRF+ and KRB-FX-CF2.
	b1, err := PRFPlus(k1, []byte(pepper1), size)
	if err != nil {
		return types.EncryptionKey{}, err
	}

	b2, err := PRFPlus(k2, []byte(pepper2), size)
	if err != nil {
		return types.EncryptionKey{}, err
	}

	subtle.XORBytes(b1, b1, b2)

	return types.EncryptionKey{KeyType: k1.KeyType, KeyValue: et.RandomToKey(b1)}, nil
}
