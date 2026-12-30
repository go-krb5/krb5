// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package spnego

import (
	"errors"

	"github.com/go-krb5/krb5/gssapi"
	"github.com/go-krb5/krb5/types"
)

// NewSecurityLayerSession returns a session that protects messages exchanged with the acceptor of the Kerberos
// context this initiator established, as RFC 4121 per-message Wrap tokens. It is how a protocol that encrypts its
// messages after an HTTP Negotiate exchange, such as the MS-WSMV message encryption WinRM uses, obtains what it
// protects them with.
//
// It must be called after InitSecContext, and after VerifyMutual where the context asked for mutual
// authentication. The session is set up as RFC 4121 describes:
//
//   - The key is the subkey the acceptor asserted in its AP-REP if it asserted one, which also sets the
//     AcceptorSubkey flag of Section 4.2.2; otherwise the subkey of the initiator's authenticator if it carried
//     one; otherwise the session key of the ticket. This is the order of Section 2.
//   - The tokens it sends start from the sequence number of the initiator's authenticator. The tokens it receives
//     start from the sequence number of the acceptor's AP-REP, or from the initiator's own where the acceptor sent
//     no AP-REP, as MIT krb5 and Windows do for a context established without mutual authentication.
//
// With an RC4-HMAC key, a context without mutual authentication can't encrypt messages unless
// gssapi.AllowSharedKeystream is given, and gssapi.ErrSharedKeystream is returned: both ends start from the same number
// there, which that option warns about. Messages can't be only signed with such a key unless
// gssapi.AllowReplayableIntegrity is given, and gssapi.ErrReplayableIntegrity is returned.
//
// The options given are applied after these, so a caller may add gssapi.RotateTrailer or gssapi.DCEStyle where the
// protocol needs that token layout, and may override the sequence numbers. maxBufferSize is as for
// gssapi.NewSecurityLayerSession; zero means unlimited.
//
// ASVS v5.0.0-12.3.1 (L2 / PARTIAL): messages can be encrypted on a connection without TLS, but only with
// gssapi.SecurityLayerConfidentiality.
//
// RFC4752 §3.1 (MUST / PARTIAL): a security layer needs mutual authentication and sequence detection. This doesn't
// check that they were asked for with MutualAuthentication and SequenceDetection.
// RFC7546 §4 (INFO / PARTIAL): the flags have to be checked before the context is used. A context whose mutual
// authentication wasn't verified isn't refused.
func (s *SPNEGO) NewSecurityLayerSession(layer gssapi.SecurityLayer, maxBufferSize int, opts ...gssapi.SecurityLayerOption) (*gssapi.SecurityLayerSession, error) {
	// RFC4178 §3.1 (MUST / PARTIAL): messages must not be protected with a context that is only partially established.
	// This works right after InitSecContext, so the caller has to wait for the reply.
	key, acceptorSubkey, err := s.protocolKey()
	if err != nil {
		return nil, err
	}

	recv := s.sentSeqNum
	// Counting from the number of the initiator after an AP-REP is interoperability with Apache Kerby when allowed, not RFC 4120
	// Section 5.5.1: https://www.rfc-editor.org/rfc/rfc4120#section-5.5.1
	if s.acceptorReplied && !newKRB5TokenOptions(s.tokenOptions...).acceptorSequenceFromInitiator {
		recv = s.acceptorSeqNum
	}

	base := []gssapi.SecurityLayerOption{
		gssapi.InitialSendSequenceNumber(seqNum(s.sentSeqNum)),
		gssapi.InitialReceiveSequenceNumber(seqNum(recv)),
	}

	if acceptorSubkey {
		base = append(base, gssapi.AcceptorSubkey())
	}

	return gssapi.NewSecurityLayerSession(key, layer, true, maxBufferSize, append(base, opts...)...)
}

// RFC4121 §2 (INFO / FULL): the key is the subkey of the acceptor, then that of the initiator, then the session key.
// RFC1964 §1.2 (INFO / FULL): the subkey of the initiator is used if it sent one, and the session key otherwise.
func (s *SPNEGO) protocolKey() (key types.EncryptionKey, acceptorSubkey bool, err error) {
	// RFC4120 §3.2.6 (MAY / FULL): the subkey of the server is preferred to that of the client, and that to the session
	// key.
	switch {
	case len(s.sessionKey.KeyValue) == 0:
		return key, false, errors.New("spnego: this context never initiated, so there is no established context to protect messages with")
	// MS-KILE §3.1.1.2 (INFO / FULL): the subkey of the reply is used when there is one, whatever the encryption type.
	case len(s.acceptorSubkey.KeyValue) > 0:
		return s.acceptorSubkey, true, nil
	case len(s.initiatorSubkey.KeyValue) > 0:
		return s.initiatorSubkey, false, nil
	default:
		return s.sessionKey, false, nil
	}
}

// RFC4120 §5.5.1 (MAY / FULL): a negative sequence number is taken for the positive one with the same bits.
func seqNum(n int64) uint64 {
	return uint64(uint32(n)) //nolint:gosec // G115: RFC 4120 sequence numbers are 32 bits, and some implementations encode them as signed.
}
