// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package gssapi

import "errors"

var (
	// ErrSharedKeystream is returned for a session that would encrypt the messages of both ends of an RC4-HMAC context
	// with the same keystream. See AllowSharedKeystream.
	ErrSharedKeystream = errors.New("the initial sequence numbers of both ends must be known and differ to encrypt messages with an RC4-HMAC key, which mutual authentication provides")

	// ErrReplayableIntegrity is returned for a session that would only sign messages with an RC4-HMAC key. See
	// AllowReplayableIntegrity.
	ErrReplayableIntegrity = errors.New("messages that are only signed with an RC4-HMAC key can be replayed or returned to their sender, so they must be encrypted")
)
