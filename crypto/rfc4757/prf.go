// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package rfc4757

import (
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec
)

// PseudoRandom is the pseudo-random function of the RC4-HMAC encryption types, RFC 4757 Section 5, which is the HMAC-SHA1
// of the octet string: https://www.rfc-editor.org/rfc/rfc4757#section-5
//
// ASVS v5.0.0-11.4.1 (L1 / NONE): SHA-1 isn't approved to derive keys. RFC 4757 fixes it for this function.
// RFC4757 §5 (INFO / FULL): the output is the whole HMAC-SHA1 of the input with the protocol key.
func PseudoRandom(key, b []byte) []byte {
	h := hmac.New(sha1.New, key)
	h.Write(b)

	return h.Sum(nil)
}
