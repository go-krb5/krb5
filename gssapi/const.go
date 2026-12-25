// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package gssapi

const (
	// confounderLen is the length of the confounder of RFC 1964 Section 1.2.2.3 and RFC 4757 Section 7.3.
	confounderLen = 8

	// rc4UsageMIC is the key derivation salt of the checksum of RFC 4757 Section 7.2.
	rc4UsageMIC = 15

	// rc4UsageWrap is that of a wrap token. RFC 4757 Section 7.3 has 15 for it too, but Windows, MIT krb5, Heimdal and the
	// JDK all use 13, which is what Section 3 of the RFC translates key usage 23 to.
	rc4UsageWrap = 13
)
