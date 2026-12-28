// SPDX-FileCopyrightText: 2018 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package gssapi

import (
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/iana/keyusage"
)

const (
	testMICPayload = "deadbeef"
	// What a kerberized server might send.
	testMICChallengeFromAcceptor = "040401ffffffffff00000000575e85d6c34d12ba3e5b1b1310cd9cb3"
	// What an initiator client could reply.
	testMICChallengeReplyFromInitiator = "040400ffffffffff00000000000000009649ca09d2f1bc51ff6e5ca3"

	acceptorSign  = keyusage.GSSAPI_ACCEPTOR_SIGN
	initiatorSign = keyusage.GSSAPI_INITIATOR_SIGN
)

const (
	mitKindMIC         = "mic"
	mitKindWrapIOV     = "wrap_iov"
	mitSenderInitiator = "initiator"
)

const (
	// What a kerberized server might send.
	testChallengeFromAcceptor = "050401ff000c000000000000575e85d601010000853b728d5268525a1386c19f"
	// What an initiator client could reply.
	testChallengeReplyFromInitiator = "050400ff000c000000000000000000000101000079a033510b6f127212242b97"
	// session key used to sign the tokens above.
	sessionKey     = "14f9bde6b50ec508201a97f74c4e5bd3"
	sessionKeyType = 17

	acceptorSeal  = keyusage.GSSAPI_ACCEPTOR_SEAL
	initiatorSeal = keyusage.GSSAPI_INITIATOR_SEAL
)

var rotationLayouts = []struct {
	id       int32
	checksum int
}{
	{etypeID.AES128_CTS_HMAC_SHA1_96, 12},
	{etypeID.AES256_CTS_HMAC_SHA1_96, 12},
	{etypeID.AES128_CTS_HMAC_SHA256_128, 16},
	{etypeID.AES256_CTS_HMAC_SHA384_192, 24},
}

// securityLayerEtypes are the encryption types a security layer session is exercised against. They cover the
// ciphertext stealing types, the stream cipher and the one type whose message block size makes filler necessary.
var securityLayerEtypes = []int32{
	etypeID.AES128_CTS_HMAC_SHA1_96,
	etypeID.AES256_CTS_HMAC_SHA1_96,
	etypeID.AES128_CTS_HMAC_SHA256_128,
	etypeID.AES256_CTS_HMAC_SHA384_192,
	etypeID.DES3_CBC_SHA1_KD,
	etypeID.RC4_HMAC,
}
