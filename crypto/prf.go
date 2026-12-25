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
func PseudoRandom(key types.EncryptionKey, input []byte) ([]byte, error) {
	et, err := GetEType(key.KeyType)
	if err != nil {
		return nil, fmt.Errorf("error getting encryption type: %w", err)
	}

	if n := et.GetKeyByteSize(); len(key.KeyValue) != n {
		return nil, fmt.Errorf("the key is %d octets long, where encryption type %d has %d", len(key.KeyValue), key.KeyType, n)
	}

	switch key.KeyType {
	case etypeID.RC4_HMAC:
		return rfc4757.PseudoRandom(key.KeyValue, input), nil
	case etypeID.AES128_CTS_HMAC_SHA256_128, etypeID.AES256_CTS_HMAC_SHA384_192:
		return et.DeriveRandom(key.KeyValue, input)
	default:
		return rfc3961.PseudoRandom(key.KeyValue, input, et)
	}
}
