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

	// ErrNotAnonymous is returned for a token with ContextFlagAnon that would have the identity of the client. Use a client
	// of client.NewAnonymous for an anonymous one.
	ErrNotAnonymous = errors.New("an anonymous context was asked for, but the ticket has the identity of the client")

	// ErrSequenceNumbersExhausted is returned when a session can't send or receive another message without using a
	// sequence number again. Establish a new context. It only affects the encryption types that UsesRFC1964Tokens
	// reports and sessions with SequenceNumbersOf32Bits, whose numbers have 32 bits.
	ErrSequenceNumbersExhausted = errors.New("the sequence numbers of the context are used up, so a new one has to be established")
)

// ErrDelegationMissing is returned by Marshal when GSS_C_DELEG_FLAG is set in Flags but Deleg is empty. RFC 4121
// Section 4.1.1 makes DlgOpt, Dlgth and Deleg present if and only if the flag is set, so the two cannot disagree.
// Emitting the flag with those fields zeroed is what MIT rejects with GSS_S_FAILURE on reading DlgOpt as 0.
var ErrDelegationMissing = errors.New("delegation flag set without a delegated credential")

// ErrDelegationTooLarge is returned by Marshal when Deleg exceeds ChecksumMaxDelegLen.
var ErrDelegationTooLarge = errors.New("delegated credential too large")

// ErrDelegationMalformed is returned by Unmarshal when a checksum claims delegation but the fields carrying it
// cannot be read. Callers match against it with [errors.Is].
var ErrDelegationMalformed = errors.New("malformed delegation in authenticator checksum")

// ErrChannelBindingUndefined is returned when a channel binding cannot be derived from the connection. The binding
// is not merely unavailable: deriving one anyway would produce a value the peer computes differently, so
// authentication would fail with nothing to point at. Callers should either fall back to no channel binding or
// treat the connection as unusable, rather than substituting another value.
var ErrChannelBindingUndefined = errors.New("channel binding is undefined for this connection")
