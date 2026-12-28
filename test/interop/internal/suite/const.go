// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"bytes"
	"slices"
	"strings"

	"github.com/go-krb5/krb5/gssapi"
	"github.com/go-krb5/krb5/spnego"
)

// Names in the realm that every image has.
const (
	Realm            = "INTEROP.TEST"
	ServicePrincipal = "HTTP/web.interop.test"
	Hostname         = "HTTP@web.interop.test"

	proxied = "cifs/file.interop.test"
)

// Encryption types, as a krb5.conf has them.
const (
	AES256     = "aes256-cts-hmac-sha1-96"
	AES128     = "aes128-cts-hmac-sha1-96"
	AES256SHA2 = "aes256-cts-hmac-sha384-192"
	AES128SHA2 = "aes128-cts-hmac-sha256-128"
	DES3       = "des3-cbc-sha1"
	RC4        = "arcfour-hmac-md5"

	Camellia256 = "camellia256-cts-cmac"
	Camellia128 = "camellia128-cts-cmac"
)

var (
	// EveryEType are the encryption types of this library, including those which are deprecated, but without Camellia.
	EveryEType = []string{AES256, AES128, AES256SHA2, AES128SHA2, DES3, RC4}

	// MITETypes are those of MIT krb5, which is the only one of these with RFC 6803.
	MITETypes = append(slices.Clone(EveryEType), Camellia256, Camellia128)

	// LongText is longer than a message of most protocols.
	LongText = strings.Repeat("body ", 20000)

	// Mutual asks for mutual authentication.
	Mutual = spnego.MutualAuthentication()

	layerNames = map[gssapi.SecurityLayer]string{gssapi.SecurityLayerConfidentiality: "Confidentiality", gssapi.SecurityLayerIntegrity: "Integrity"}

	messageSizes = [][]byte{[]byte("one"), {}, bytes.Repeat([]byte{0x02}, 16), bytes.Repeat([]byte{0x03}, 17), bytes.Repeat([]byte{0x04}, 70000), []byte("last")}
)
