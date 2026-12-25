// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package interop

const (
	realm            = "INTEROP.TEST"
	servicePrincipal = "HTTP/web.interop.test"
	proxied          = "cifs/file.interop.test"
	hostname         = "HTTP@web.interop.test"

	aes256     = "aes256-cts-hmac-sha1-96"
	aes128     = "aes128-cts-hmac-sha1-96"
	aes256sha2 = "aes256-cts-hmac-sha384-192"
	aes128sha2 = "aes128-cts-hmac-sha256-128"
	des3       = "des3-cbc-sha1"
	rc4        = "arcfour-hmac-md5"
)

var (
	kdcs = []implementation{
		{name: "mit", etypes: []string{aes256, aes128, aes256sha2, aes128sha2, des3, rc4}},
		{name: "heimdal", etypes: []string{aes256, aes128, aes256sha2, aes128sha2, des3, rc4}, passwordOverUDP: true, startsAtZero: true, s4u2proxy: true},
		{name: "samba", etypes: []string{aes256, aes128, rc4}, s4u2proxy: true, pac: true},
	}

	java = implementation{name: "java", etypes: []string{aes256, aes128, aes256sha2, aes128sha2, des3, rc4}}
)
