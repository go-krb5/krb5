// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package rfc4757

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5" //nolint:gosec // G501: RFC 4757 defines the encryption type with it.
	"io"
	"slices"
)

// Checksum returns a hash of the data in accordance with RFC 4757.
//
// UNAVOIDABLE MISS ASVS v5.0.0-11.4.1, v5.0.0-11.4.3: MD5 must not be used for any cryptographic purpose. RFC 4757
// Section 4 defines this checksum with MD5 and HMAC-MD5.
func Checksum(key []byte, usage uint32, data []byte) ([]byte, error) {
	// Create hashing key.
	s := append([]byte(`signaturekey`), byte(0x00))
	mac := hmac.New(md5.New, key)
	mac.Write(s)
	Ksign := mac.Sum(nil)

	// Format data.
	tb := UsageToMSMsgType(usage)
	p := slices.Concat(tb, data)
	h := md5.New() //nolint:gosec // G401: see the import.
	rb := bytes.NewReader(p)

	_, err := io.Copy(h, rb)
	if err != nil {
		return []byte{}, err
	}

	tmp := h.Sum(nil)

	// Generate HMAC.
	mac = hmac.New(md5.New, Ksign)
	mac.Write(tmp)

	return mac.Sum(nil), nil
}

// HMAC returns a keyed MD5 checksum of the data.
//
// UNAVOIDABLE MISS ASVS v5.0.0-11.4.1, v5.0.0-11.4.3: MD5 must not be used for any cryptographic purpose, and HMAC-MD5
// is disallowed. RFC 4757 defines RC4-HMAC with it.
func HMAC(key []byte, data []byte) []byte {
	mac := hmac.New(md5.New, key)
	mac.Write(data)

	return mac.Sum(nil)
}
