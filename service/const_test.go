// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package service

// wantMsgNoGSSAPIChecksum is the message verifyChannelBinding reports when the authenticator's checksum is not a
// usable RFC 4121 Section 4.1.1 GSS-API checksum: wrong checksum type, or too short to carry one.
const wantMsgNoGSSAPIChecksum = "does not contain a GSSAPI checksum"

const (
	basicRealm   = "TEST.GOKRB5"
	basicService = "HTTP/host.test.gokrb5"
	basicUser    = "alice"
)

const testSRealm = "TEST.GOKRB5"
