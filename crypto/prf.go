// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"fmt"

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

	// RFC6113 §5.1 (INFO / PARTIAL): this is the pseudo-random operation of PRF+ and KRB-FX-CF2, which are not here
	// themselves. Nor is KRB-FX-CF1.
	// RFC8062 §7.1 (INFO / PARTIAL): this is the pseudo-random operation of PRF+ and KRB-FX-CF2, which are not here
	// themselves.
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
