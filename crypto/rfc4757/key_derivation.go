// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package rfc4757

import (
	"encoding/binary"
	"errors"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/crypto/md4" //nolint:gosec,staticcheck // TODO: Ensure this is not registered by default.
)

// StringToKey returns a key derived from the string provided according to the definition in RFC 4757.
//
// RFC 4757 Section 2 takes the MD4 hash of the password's "Windows UNICODE" form, each character "encoded in
// little-endian format of 2 octets each", which is UTF-16LE. A character outside the Basic Multilingual Plane takes a
// surrogate pair, and a password that is not valid UTF-8 has no such form and is refused.
//
// UNAVOIDABLE MISS ASVS v5.0.0-11.4.1, v5.0.0-11.4.4: A key derived from a password has to be stretched with an
// approved function. RFC 4757 Section 2 defines it as one unsalted MD4 hash.
func StringToKey(secret string) ([]byte, error) {
	// ASVS v5.0.0-1.4.1, v5.0.0-6.2.8: A password that would be changed by the conversion to UTF-16 is refused rather
	// than used in another form.
	if !utf8.ValidString(secret) {
		return nil, errors.New("rc4-hmac string-to-key requires a password that is valid UTF-8")
	}

	u := utf16.Encode([]rune(secret))
	b := make([]byte, 0, len(u)*2)

	for _, c := range u {
		b = binary.LittleEndian.AppendUint16(b, c)
	}

	h := md4.New() //nolint:gosec // RFC 4757 Section 2 defines the key as an MD4 hash.
	_, _ = h.Write(b)

	return h.Sum(nil), nil
}

func deriveKeys(key, checksum []byte, usage uint32, export bool) (k1, k2, k3 []byte) {
	k1 = key
	k2 = HMAC(k1, UsageToMSMsgType(usage))
	k3 = HMAC(k2, checksum)

	return
}
