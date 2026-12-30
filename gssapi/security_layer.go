// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package gssapi

import (
	"bytes"
	"crypto/hmac"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"sync"
	"time"

	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/crypto/etype"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/types"
)

// SecurityLayer is a SASL security layer as defined in RFC 4752 section 3.1.
// The values are the individual bits of the security layer bit-mask exchanged during the second leg of the
// GSSAPI SASL mechanism, so they can be used directly when reading or writing that bit-mask.
type SecurityLayer byte

// RFC4752 §3.3 (INFO / FULL): these are the bits of the three security layers.
const (
	// SecurityLayerNone provides authentication only. Messages are passed through unprotected.
	SecurityLayerNone SecurityLayer = 1 << iota
	// SecurityLayerIntegrity provides integrity protection. Messages are signed with a checksum but not encrypted.
	SecurityLayerIntegrity
	// SecurityLayerConfidentiality provides confidentiality and integrity protection. Messages are encrypted.
	SecurityLayerConfidentiality
)

// String returns the name of the security layer.
func (l SecurityLayer) String() string {
	switch l {
	case SecurityLayerNone:
		return "none"
	case SecurityLayerIntegrity:
		return "integrity"
	case SecurityLayerConfidentiality:
		return "confidentiality"
	}

	return fmt.Sprintf("unknown security layer (%d)", byte(l))
}

// SecurityLayerSession applies a negotiated SASL security layer to the messages of an established GSS-API context.
//
// Messages are protected as RFC 4121 Wrap tokens using the context's session key, and the sequence numbers of the
// tokens sent and received are tracked so that reordered, replayed and dropped messages are rejected. The tokens are those
// of RFC 1964 and RFC 4757 for the encryption types that UsesRFC1964Tokens reports.
//
// A session is safe for concurrent use. Callers that wrap messages from more than one goroutine must, however, put
// the resulting tokens on the wire in the order they were produced, otherwise the receiver rejects them as out of
// sequence. SecureConn does this for its callers.
//
// RFC4422 §6.3 (SHOULD / NONE): a layer should be replaced by authenticating again before it expires. A session doesn't
// know when the ticket ends, so that is left to the application.
// RFC2743 §2.2.5 (INFO / NONE): a session doesn't know how long the context is valid, and can be used after the ticket
// has ended.
type SecurityLayerSession struct {
	key                  types.EncryptionKey
	encType              etype.EType
	layer                SecurityLayer
	isInitiator          bool
	maxBufferSize        int
	maxReceiveBufferSize int

	acceptorSubkey bool
	rotateTrailer  bool
	dceStyle       bool

	// rfc1964Overhead is only set for the encryption types that UsesRFC1964Tokens reports.
	rfc1964Overhead int

	// ASVS v5.0.0-15.4.1 (L3 / FULL): the sequence numbers are only read and changed while this lock is held.
	mu         sync.Mutex
	sendSeqNum uint64
	recvSeqNum uint64
	recvSeqSet bool
	sendSeqSet bool
	seqMask    uint64

	// The limits are zero unless the sequence numbers have 32 bits. That to send can be lower than the one to receive.
	sent         uint64
	received     uint64
	sendLimit    uint64
	receiveLimit uint64

	allowSharedKeystream     bool
	allowReplayableIntegrity bool
}

// SecurityLayerOption configures a SecurityLayerSession.
type SecurityLayerOption func(*SecurityLayerSession)

// InitialSendSequenceNumber sets the sequence number carried by the first token the session emits.
// RFC 4121 section 4.2.6.2 takes this from the sequence number of the authenticator of the AP_REQ for an initiator
// and from the AP_REP for an acceptor. It defaults to zero.
func InitialSendSequenceNumber(n uint64) SecurityLayerOption {
	return func(s *SecurityLayerSession) {
		s.sendSeqNum = n
		s.sendSeqSet = true
	}
}

// InitialReceiveSequenceNumber sets the sequence number expected on the first token the session receives.
// When it is not set the session accepts whatever sequence number the first token carries and requires every
// subsequent token to continue from it.
func InitialReceiveSequenceNumber(n uint64) SecurityLayerOption {
	return func(s *SecurityLayerSession) {
		s.recvSeqNum = n
		s.recvSeqSet = true
	}
}

// MaxReceiveBufferSize sets the largest buffer of protected data that the session accepts, where that isn't the size given
// to NewSecurityLayerSession, which is then only that of the buffers it produces. Zero means unlimited.
//
// RFC 4752 Section 3.1 has each end tell the other "the maximum size output_message" that it "is able to receive",
// https://www.rfc-editor.org/rfc/rfc4752#section-3.1, so the two can differ. With the GSS-SPNEGO mechanism neither end tells
// the other. Cyrus SASL, which OpenLDAP uses, then sends slightly more than the 65536 bytes that it accepts.
func MaxReceiveBufferSize(n int) SecurityLayerOption {
	return func(s *SecurityLayerSession) {
		s.maxReceiveBufferSize = n
	}
}

// SequenceNumbersOf32Bits has the sequence numbers of both ends continue from 0 after 4294967295. Unless it is given, they
// continue to 2^64. It has no effect with the encryption types that UsesRFC1964Tokens reports, whose numbers have 32 bits.
//
// This is an interoperability option, not part of the specification. RFC 4121 Section 4.2.1 has a sequence number that "is
// a 64 bit integer", https://www.rfc-editor.org/rfc/rfc4121#section-4.2.1
//
// OpenJDK and Apache Kerby only count 32 bits. That matters where the initial number is close to the end, such as with
// Apache Kerby, whose initiator starts from 4294967295 and sends 0 with its second message.
//
// Each end stops with ErrSequenceNumbersExhausted after 2^32 messages, before a number is used again.
//
// RFC4121 §4.2.1 (MUST / PARTIAL): the number has 64 bits unless this is given.
func SequenceNumbersOf32Bits() SecurityLayerOption {
	return func(s *SecurityLayerSession) {
		s.seqMask = math.MaxUint32
	}
}

// AllowSharedKeystream has NewSecurityLayerSession create a session that encrypts with an RC4-HMAC key even though the
// initial sequence numbers of both ends are equal or not given, where it otherwise returns ErrSharedKeystream. It has no
// effect with other encryption types or on messages that are only signed.
//
// This is an interoperability option. RFC 4757 Section 7.3 derives the key of a message from the session key and the
// sequence number alone, https://www.rfc-editor.org/rfc/rfc4757#section-7.3, and both ends of a context without mutual
// authentication start from the number in the AP_REQ, as MIT krb5 does. Peers that don't support mutual authentication
// can only be reached this way.
//
// WARNING: the messages that both ends send with the same number are then encrypted with the same keystream. Whoever
// records them and knows or guesses one can read as much of the other, without the key. Use mutual authentication, such
// as spnego.MutualAuthentication, or an AES key instead, or protect the connection with TLS.
//
// ASVS v5.0.0-11.3.4 (L3 / PARTIAL): with this option both ends can encrypt a message with the same RC4 keystream.
func AllowSharedKeystream() SecurityLayerOption {
	return func(s *SecurityLayerSession) {
		s.allowSharedKeystream = true
	}
}

// AllowReplayableIntegrity has NewSecurityLayerSession create a session that only signs messages with an RC4-HMAC key,
// where it otherwise returns ErrReplayableIntegrity. It has no effect with other encryption types or on messages that are
// encrypted.
//
// This is an interoperability option, for peers that only offer the integrity layer. The checksum of RFC 4757 Section
// 7.2 doesn't cover the sequence number and the direction of a token, which are only encrypted with a keystream that
// depends on the checksum: https://www.rfc-editor.org/rfc/rfc4757#section-7.2. Encrypted messages aren't affected, since
// Section 7.3 derives the key of the message from the sequence number.
//
// WARNING: whoever can change the traffic can then have a message accepted again, or have it accepted by its own sender,
// without the key. The session no longer rejects replayed messages. Negotiate the confidentiality layer or an AES key
// instead, or protect the connection with TLS.
//
// ASVS v5.0.0-4.1.5 (L3 / PARTIAL): with this option messages are signed, but the session cannot detect one that is
// replayed or reflected.
func AllowReplayableIntegrity() SecurityLayerOption {
	return func(s *SecurityLayerSession) {
		s.allowReplayableIntegrity = true
	}
}

// AcceptorSubkey declares that the key the session is given is the subkey the acceptor asserted in its AP_REP. RFC
// 4121 section 4.2.2 has every token protected with that key carry the AcceptorSubkey flag, whichever end emitted
// it, so the session sets the flag on the tokens it sends and requires it on the tokens it receives. Without this
// option the session refuses a token carrying the flag, since the key it names is not the one the session holds.
func AcceptorSubkey() SecurityLayerOption {
	return func(s *SecurityLayerSession) {
		s.acceptorSubkey = true
	}
}

// RotateTrailer has the session rotate the trailer of every token it emits to directly after the token header, as
// RFC 4121 section 4.2.5 permits. It is the layout the gss_wrap_iov of MIT krb5 produces for a context that is not
// DCE style: the RRC field is the length of the checksum for an integrity protected token, which is 12 for the
// AES-SHA1 encryption types of RFC 3962, and the length of the filler, the encrypted copy of the header and the
// checksum for a confidentiality protected one, which is 28 for the same types since they need no filler. Protocols
// that carry the token header apart from the protected message, such as the MS-WSMV message encryption WinRM uses,
// depend on it. Windows itself produces confidentiality protected tokens in the DCEStyle layout, as MS-KILE section
// 3.4.5.4.1 describes, and RFC 4121 section 4.2.5 requires a receiver to accept any rotation count.
//
// Received tokens are accepted whatever their rotation count, with or without this option.
//
// The option is only accepted with the encryption types of RFC 3962, RFC 6803 and RFC 8009. Neither Windows nor MIT krb5
// produces RFC 4121 tokens with the older types: MS-KILE has Windows use RFC 4757 tokens for RC4-HMAC, and MIT krb5
// uses RFC 1964 tokens for RC4-HMAC and triple DES. With RC4-HMAC the rotation would not reach the trailer either,
// since RFC 4757 puts the checksum at the start of the ciphertext.
func RotateTrailer() SecurityLayerOption {
	return func(s *SecurityLayerSession) {
		s.rotateTrailer = true
	}
}

// DCEStyle has the session produce and read confidentiality protected tokens the way a context established with
// GSS_C_DCE_STYLE does in Windows and MIT krb5. It implies RotateTrailer.
//
// Such a token always carries filler: when the plaintext needs no padding, which is always so for the encryption types
// that use ciphertext stealing, EC is the cipher block size of the encryption type. Windows also rotates such a token
// by EC plus RRC rather than by RRC alone, so the RRC field excludes the filler while the rotation includes it. MS-KILE
// section 3.4.5.4.1 describes this for GSS_WrapEx with the AES-SHA1 encryption types: EC of one cipher block, an RRC
// field of 28 and a rotation of RRC plus EC. MIT krb5 matches this in both directions and so does the session; tokens
// from a peer that is not using the DCE style are misread by a session that is, and the other way round.
//
// Like RotateTrailer, the option is only accepted with the encryption types of RFC 3962, RFC 6803 and RFC 8009.
//
// MS-KILE §3.4.5.1 (MUST / PARTIAL): only the layout of the messages is supported. The client does not send the third
// message, and its AP-REQ always has the GSS-API framing. A service only reads one without it with AcceptUnframedAPReq.
func DCEStyle() SecurityLayerOption {
	return func(s *SecurityLayerSession) {
		s.rotateTrailer = true
		s.dceStyle = true
	}
}

func rotatableEType(id int32) bool {
	switch id {
	case etypeID.AES128_CTS_HMAC_SHA1_96, etypeID.AES256_CTS_HMAC_SHA1_96,
		etypeID.AES128_CTS_HMAC_SHA256_128, etypeID.AES256_CTS_HMAC_SHA384_192,
		etypeID.CAMELLIA128_CTS_CMAC, etypeID.CAMELLIA256_CTS_CMAC:
		return true
	default:
		return false
	}
}

// NewSecurityLayerSession returns a session that protects messages with the security layer provided using the
// session key of an established GSS-API context.
//
// isInitiator must be true on the side that initiated the context, which for SASL is the client, and false on the
// side that accepted it. It selects the key usage values and the token direction flag of RFC 4121 section 4.2.2, so
// the two ends of a context must not agree on the same value.
//
// maxBufferSize is the largest buffer of protected data either end will handle, as negotiated per RFC 4752
// section 3.1. It bounds the size of the tokens the session produces and of those it accepts, and excludes the
// length prefix of RFC 4422 section 3.7. Zero means unlimited. MaxReceiveBufferSize sets another size for those it accepts.
//
// To encrypt with an RC4-HMAC key, both InitialSendSequenceNumber and InitialReceiveSequenceNumber have to be given and
// have to differ. ErrSharedKeystream is returned otherwise, see AllowSharedKeystream. Such a session can send as many
// messages as there are numbers from the first to the second, and then returns ErrSequenceNumbersExhausted. Messages
// can't be only signed with such a key, and ErrReplayableIntegrity is returned for the integrity layer, see
// AllowReplayableIntegrity.
func NewSecurityLayerSession(key types.EncryptionKey, layer SecurityLayer, isInitiator bool, maxBufferSize int, opts ...SecurityLayerOption) (*SecurityLayerSession, error) { //nolint:gocyclo // One check after the other, which are easier to audit together.
	switch layer {
	case SecurityLayerNone, SecurityLayerIntegrity, SecurityLayerConfidentiality:
	default:
		return nil, fmt.Errorf("invalid security layer: %d", byte(layer))
	}

	if maxBufferSize < 0 {
		return nil, fmt.Errorf("invalid maximum buffer size: %d", maxBufferSize)
	}

	// ASVS v5.0.0-9.1.2 (L1 / FULL): an encryption type that isn't registered is refused.
	et, err := crypto.GetEType(key.KeyType)
	if err != nil {
		return nil, fmt.Errorf("could not get the encryption type of the session key: %w", err)
	}

	s := &SecurityLayerSession{
		key:                  key,
		encType:              et,
		layer:                layer,
		isInitiator:          isInitiator,
		maxBufferSize:        maxBufferSize,
		maxReceiveBufferSize: maxBufferSize,
		seqMask:              math.MaxUint64,
	}

	for _, opt := range opts {
		opt(s)
	}

	s.sendSeqNum &= s.seqMask
	s.recvSeqNum &= s.seqMask

	if s.maxReceiveBufferSize < 0 {
		return nil, fmt.Errorf("invalid maximum receive buffer size: %d", s.maxReceiveBufferSize)
	}

	if s.rotateTrailer && !rotatableEType(key.KeyType) {
		return nil, fmt.Errorf("the RotateTrailer and DCEStyle token layouts are only supported with the encryption types of RFC 3962, RFC 6803 and RFC 8009, not encryption type %d", key.KeyType)
	}

	if UsesRFC1964Tokens(key.KeyType) {
		if s.rfc1964Overhead, err = rfc1964Overhead(key); err != nil {
			return nil, err
		}
	}

	if UsesRFC1964Tokens(key.KeyType) || s.seqMask == math.MaxUint32 {
		s.sendLimit, s.receiveLimit = 1<<32, 1<<32
	}

	// RFC4757 §8 (INFO / FULL): the sequence numbers of the two directions have to be different, as they decide the
	// keystream. AllowSharedKeystream turns this off.
	if s.sharesKeystream() && !s.allowSharedKeystream {
		// ASVS v5.0.0-11.3.4 (L3 / FULL): a session in which both ends would use the same RC4 keystream is refused,
		// unless AllowSharedKeystream is given.
		return nil, ErrSharedKeystream
	}

	if s.layer == SecurityLayerConfidentiality && isRC4(key.KeyType) && !s.allowSharedKeystream {
		// ASVS v5.0.0-11.3.4 (L3 / FULL): the session stops before it gets to the number that the other end started
		// from, whose keystream has been used. AllowSharedKeystream turns this off.
		s.sendLimit = uint64(uint32(s.recvSeqNum) - uint32(s.sendSeqNum)) //nolint:gosec // G115: the numbers of RFC 1964 have 32 bits.
	}

	if s.layer == SecurityLayerIntegrity && isRC4(key.KeyType) && !s.allowReplayableIntegrity {
		// ASVS v5.0.0-4.1.5 (L3 / FULL): a session that couldn't detect a replayed message is refused, unless
		// AllowReplayableIntegrity is given.
		return nil, ErrReplayableIntegrity
	}

	if o := s.tokenOverhead(); maxBufferSize > 0 && maxBufferSize <= o {
		return nil, fmt.Errorf("maximum buffer size %d is too small: a %s token of encryption type %d has an overhead of %d bytes", maxBufferSize, layer, key.KeyType, o)
	}

	return s, nil
}

func (s *SecurityLayerSession) sharesKeystream() bool {
	if s.layer != SecurityLayerConfidentiality || !isRC4(s.key.KeyType) {
		return false
	}

	return !s.sendSeqSet || !s.recvSeqSet || uint32(s.sendSeqNum) == uint32(s.recvSeqNum) //nolint:gosec // G115: see above.
}

func isRC4(id int32) bool {
	return id == etypeID.RC4_HMAC || id == etypeID.RC4_HMAC_EXP
}

// Layer returns the security layer the session applies.
func (s *SecurityLayerSession) Layer() SecurityLayer {
	return s.layer
}

// MaxBufferSize returns the largest buffer of protected data the session produces, and accepts unless MaxReceiveBufferSize
// was given, excluding the length prefix of RFC 4422 section 3.7. Zero means unlimited.
func (s *SecurityLayerSession) MaxBufferSize() int {
	return s.maxBufferSize
}

// WrapSizeLimit returns the largest message Wrap will accept without exceeding the session's maximum buffer size.
// It returns zero when the session has no maximum buffer size.
//
// RFC2743 §2.2.7 (INFO / FULL): a message of this size has a token that isn't larger than the maximum.
func (s *SecurityLayerSession) WrapSizeLimit() int {
	if s.maxBufferSize <= 0 {
		return 0
	}

	// RFC3961 §9 (INFO / FULL): the largest message that fits in a buffer is computed for the application.
	return s.maxBufferSize - s.tokenOverhead()
}

func (s *SecurityLayerSession) tokenOverhead() int {
	if s.layer == SecurityLayerNone {
		return 0
	}

	if UsesRFC1964Tokens(s.key.KeyType) {
		return s.rfc1964Overhead
	}

	// The token header and the checksum or integrity hash of the encryption type.
	o := HdrLen + s.encType.GetHMACBitLength()/8

	if s.layer == SecurityLayerConfidentiality {
		// The confounder of the encryption type, the copy of the header appended to the plaintext and the largest
		// filler that may be needed to align the plaintext to the message block size.
		o += s.encType.GetConfounderByteSize() + HdrLen

		filler := 0
		if m := s.encType.GetMessageBlockByteSize(); m > 1 {
			filler = m - 1
		}

		if b := s.encType.GetCypherBlockBitLength() / 8; s.dceStyle && b > filler {
			filler = b
		}

		o += filler
	}

	return o
}

// Wrap protects a message with the session's security layer and returns it as an RFC 4121 Wrap token, or as one of RFC
// 1964 Section 1.2.2 for the encryption types that UsesRFC1964Tokens reports.
//
// For SecurityLayerNone the message is returned unchanged. For SecurityLayerIntegrity the token carries the message
// in plaintext followed by a checksum over the message and the token header. For SecurityLayerConfidentiality the
// token carries the message, filler and a copy of the token header encrypted with the session key, which the
// encryption type of RFC 3961 integrity protects as well.
//
// ASVS v5.0.0-4.1.5 (L3 / FULL): every message has a keyed checksum or authenticated encryption of its own, unless the
// layer is SecurityLayerNone.
//
// RFC2743 §2.3.3 (INFO / FULL): a message is protected as GSS_Wrap does, also an empty one.
func (s *SecurityLayerSession) Wrap(message []byte) ([]byte, error) {
	if s.layer == SecurityLayerNone {
		// ASVS v5.0.0-12.3.1 (L2 / SCOPE): nothing is encrypted with SecurityLayerNone. Only use it over TLS.
		return message, nil
	}

	if message == nil {
		message = []byte{}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	// ASVS v5.0.0-1.4.2 (L2 / FULL): a session whose numbers have 32 bits ends before one is used again. 64 bits don't
	// run out.
	if s.sendLimit > 0 && s.sent >= s.sendLimit {
		return nil, ErrSequenceNumbersExhausted
	}

	// RFC4121 §4.2.2 (MUST / FULL): only flags that are defined are set.
	flags := byte(0)
	if !s.isInitiator {
		flags |= FlagSentByAcceptor
	}

	// RFC4121 §2 (MUST / FULL): a token is flagged if it is protected with the subkey of the acceptor.
	if s.acceptorSubkey {
		flags |= FlagAcceptorSubkey
	}

	var (
		token []byte
		err   error
	)

	// RFC4121 §3 (INFO / FULL): the algorithms are always those of the key.
	// RFC2743 §1.2.4 (INFO / PARTIAL): there is only the default quality of protection. The caller cannot choose
	// another.
	switch {
	case UsesRFC1964Tokens(s.key.KeyType):
		token, err = wrapRFC1964(message, s.key, !s.isInitiator, s.layer == SecurityLayerConfidentiality, uint32(s.sendSeqNum)) //nolint:gosec // G115: the numbers of RFC 1964 have 32 bits.
	case s.layer == SecurityLayerConfidentiality:
		token, err = s.wrapSealed(flags|FlagSealed, message)
	default:
		// ASVS v5.0.0-12.3.1 (L2 / SCOPE): messages can be read with SecurityLayerIntegrity. Use
		// SecurityLayerConfidentiality or TLS if that matters.
		token, err = s.wrapSigned(flags, message)
	}

	if err != nil {
		return nil, err
	}

	// RFC4422 §3.7 (MUST / FULL): a buffer isn't larger than the other side accepts.
	if s.maxBufferSize > 0 && len(token) > s.maxBufferSize {
		return nil, fmt.Errorf("wrap token of %d bytes exceeds the maximum buffer size of %d bytes", len(token), s.maxBufferSize)
	}

	// ASVS v5.0.0-11.3.4 (L3 / FULL): each message has a new number, which decides the keystream of RC4.
	// RFC4757 §8 (RECOMMENDED / PARTIAL): RC4 should not be used for connections with much data. Only the number of
	// messages is limited, to at most 2^32.
	//
	// RFC4121 §4.2.1 (MUST / FULL): the number increases by one with every token.
	// RFC1964 §1.2.2.2 (INFO / FULL): the number increases by one with every token.
	s.sendSeqNum = (s.sendSeqNum + 1) & s.seqMask
	s.sent++

	return token, nil
}

func (s *SecurityLayerSession) wrapSigned(flags byte, message []byte) ([]byte, error) {
	// RFC4121 §4.2.3 (MUST / FULL): without encryption, EC is the length of the checksum.
	token := WrapToken{
		Flags:     flags,
		EC:        uint16(s.encType.GetHMACBitLength() / 8), //nolint:gosec // G115: a few octets.
		RRC:       0,
		SndSeqNum: s.sendSeqNum,
		Payload:   message,
	}

	if s.rotateTrailer {
		token.RRC = token.EC
	}

	if err := token.SetChecksum(s.key, s.keyUsage(true)); err != nil {
		return nil, fmt.Errorf("could not compute the wrap token checksum: %w", err)
	}

	return token.Marshal()
}

func (s *SecurityLayerSession) wrapSealed(flags byte, message []byte) ([]byte, error) {
	// RFC4121 §4.2.3 (MUST / FULL): with encryption, EC is the number of filler octets.
	ec := s.fillerLen(len(message))
	// MS-KILE §3.4.5.4.1 (INFO / PARTIAL): with DCEStyle, EC is one block and the message is rotated by RRC and EC. A
	// message is one buffer, so parts that are only signed are not possible.
	if s.dceStyle && ec == 0 {
		// Windows rejects a DCE style token whose EC is zero, so MIT krb5 fills one cipher block instead.
		ec = s.encType.GetCypherBlockBitLength() / 8
	}

	ec16, cksumLen := uint16(ec), uint16(s.encType.GetHMACBitLength()/8) //nolint:gosec // G115: both are a few octets.
	header := wrapTokenHeader(flags, ec16, 0, s.sendSeqNum)

	// The filler octets are left as the zero value of the slice.
	//
	// RFC4121 §4.2.4 (MUST / FULL): the header is encrypted after the message and the filler, with an RRC of zero.
	plaintext := make([]byte, len(message)+ec+HdrLen)
	copy(plaintext, message)
	copy(plaintext[len(message)+ec:], header)

	// ASVS v5.0.0-11.3.3 (L2 / FULL): the message and the header are encrypted and their integrity is protected.
	_, ciphertext, err := s.encType.EncryptMessage(s.key.KeyValue, plaintext, s.keyUsage(true))
	if err != nil {
		return nil, fmt.Errorf("could not encrypt the wrap token payload: %w", err)
	}

	var rrc, rotation uint16

	if s.rotateTrailer {
		// The trailer is the filler, the encrypted copy of the header and the checksum of the encryption type.
		rotation = ec16 + HdrLen + cksumLen
		rrc = rotation

		if s.dceStyle {
			rrc -= ec16
		}
	}

	token := make([]byte, HdrLen+len(ciphertext))
	copy(token, wrapTokenHeader(flags, ec16, rrc, s.sendSeqNum))
	copy(token[HdrLen:], rotate(ciphertext, int(rotation)))

	return token, nil
}

// RFC4121 §4.2.4 (MAY / FULL): there is only filler for the encryption types that need it.
// RFC4121 §4.2.4 (MUST / FULL): the length is chosen so that decryption leaves no residue.
func (s *SecurityLayerSession) fillerLen(messageLen int) int {
	m := s.encType.GetMessageBlockByteSize()
	if m <= 1 {
		return 0
	}

	return (m - (s.encType.GetConfounderByteSize()+messageLen+HdrLen)%m) % m
}

// Unwrap verifies a Wrap token received from the peer and returns the message it protects.
//
// For SecurityLayerNone the token is returned unchanged. Otherwise the token must protect the message at least as the
// security layer does (sealed for confidentiality, sealed or signed for integrity) and come from the other end of
// the context, its checksum must verify or its payload must decrypt, and its sequence number must be the one that
// follows the sequence number of the previous token.
//
// RFC2743 §2.3.4 (INFO / PARTIAL): a message is verified as GSS_Unwrap does. Whether it was encrypted isn't returned.
func (s *SecurityLayerSession) Unwrap(token []byte) ([]byte, error) { //nolint:gocyclo // One check after the other, which are easier to audit together.
	if s.layer == SecurityLayerNone {
		return token, nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	// ASVS v5.0.0-15.2.2 (L2 / FULL): a message over the maximum size is refused, if there is one. Zero means that
	// there isn't.
	//
	// RFC4121 §5.2 (MUST / FULL): only the negotiated maximum limits the size, so 16K octets are accepted.
	// RFC4121 §5.2 (SHOULD / FULL): 64K octets are accepted too.
	// RFC1964 §4.3 (INFO / FULL): only the negotiated maximum limits the size, so 16K octets are accepted.
	if s.maxReceiveBufferSize > 0 && len(token) > s.maxReceiveBufferSize {
		return nil, fmt.Errorf("wrap token of %d bytes exceeds the maximum buffer size of %d bytes", len(token), s.maxReceiveBufferSize)
	}

	// ASVS v5.0.0-4.1.5 (L3 / FULL): a session whose numbers have 32 bits ends before one is expected again, so an old
	// message can't be replayed then.
	if s.receiveLimit > 0 && s.received >= s.receiveLimit {
		return nil, ErrSequenceNumbersExhausted
	}

	if UsesRFC1964Tokens(s.key.KeyType) {
		return s.unwrapRFC1964(token)
	}

	// ASVS v5.0.0-1.4.1 (L2 / FULL): the length is checked before the header is read.
	if len(token) < HdrLen {
		return nil, fmt.Errorf("wrap token of %d bytes is shorter than the %d byte header", len(token), HdrLen)
	}

	// RFC4121 §4.2.6.2 (MUST / FULL): a token with another identifier or filler is refused.
	if !bytes.Equal(token[0:2], getGssWrapTokenId()[:]) {
		return nil, fmt.Errorf("wrong Token ID. Expected %s, was %s",
			hex.EncodeToString(getGssWrapTokenId()[:]), hex.EncodeToString(token[0:2]))
	}

	if token[3] != FillerByte {
		return nil, fmt.Errorf("unexpected filler byte: expecting 0xFF, was %s", hex.EncodeToString(token[3:4]))
	}

	// RFC4121 §4.2.2 (MUST / FULL): flags that aren't known are ignored.
	flags := token[2]

	// Each end of the context only ever receives tokens emitted by the other end.
	//
	// ASVS v5.0.0-9.2.2 (L2 / FULL): a message cannot be reflected to its sender.
	if fromAcceptor := flags&FlagSentByAcceptor != 0; fromAcceptor != s.isInitiator {
		if s.isInitiator {
			return nil, errors.New("expected acceptor flag is not set: expecting a token from the acceptor, not the initiator")
		}

		return nil, errors.New("unexpected acceptor flag is set: not expecting a token from the acceptor")
	}

	// RFC4121 §2 (MUST / FULL): a token without the flag is refused if the acceptor sent a subkey.
	if hasSubkey := flags&FlagAcceptorSubkey != 0; hasSubkey != s.acceptorSubkey {
		if s.acceptorSubkey {
			return nil, errors.New("acceptor subkey flag is not set: the token is not protected with the acceptor's subkey this session holds")
		}

		return nil, errors.New("unexpected acceptor subkey flag is set: the token is protected with an acceptor subkey this session does not hold")
	}

	// A peer must not downgrade to a weaker protection than the layer that was negotiated. A sealed token where
	// integrity was negotiated is a stronger one, and one the session's key opens: it is taken. RFC 4752 section
	// 3.1 asks for conf_flag FALSE on the SASL GSSAPI selection, yet clients seal it: ldap3, the Rust LDAP client,
	// always does, and Cyrus SASL, behind OpenLDAP, takes it.
	sealed := flags&FlagSealed != 0
	// ASVS v5.0.0-12.3.1 (L2 / FULL): a peer cannot fall back to messages that aren't encrypted when encryption was
	// negotiated.
	//
	// RFC4422 §6.1.2 (SHOULD / PARTIAL): messages that are protected less than was negotiated are refused. The
	// negotiation itself is left to the application.
	if !sealed && s.layer == SecurityLayerConfidentiality {
		return nil, fmt.Errorf("wrap token does not match the negotiated %s security layer: sealed flag is %t", s.layer, sealed)
	}

	ec := binary.BigEndian.Uint16(token[4:6])
	rrc := binary.BigEndian.Uint16(token[6:8])
	seq := binary.BigEndian.Uint64(token[8:16])

	// ASVS v5.0.0-4.1.5 (L3 / PARTIAL): a message that is replayed, reordered or missing is detected. The number of the
	// first one is only checked with InitialReceiveSequenceNumber, which spnego gives.
	//
	// RFC2743 §1.2.3 (INFO / PARTIAL): messages that are replayed, reordered or missing are refused. They only get a
	// plain error, not the status for each case, and detection cannot be turned off.
	// RFC2744 §4.3 (INFO / PARTIAL): messages that are replayed, reordered or missing are refused. They only get a
	// plain error, not the status for each case, and detection cannot be turned off.
	// RFC4422 §6.1.3 (INFO / FULL): a message that is replayed is refused.
	if s.recvSeqSet && seq != s.recvSeqNum {
		return nil, fmt.Errorf("wrap token sequence number %d is out of sequence, expected %d", seq, s.recvSeqNum)
	}

	data := token[HdrLen:]

	rotation := int(rrc)
	// RFC4121 §4.2.5 (MUST / PARTIAL): the count is RRC alone. With DCEStyle it is RRC plus EC, as Windows has it.
	// MS-KILE §3.4.5.4.1 (INFO / FULL): the rotation of a received message is RRC and EC with DCEStyle.
	if s.dceStyle && sealed {
		rotation += int(ec)
	}

	data = unrotate(data, rotation)

	var (
		message []byte
		err     error
	)

	if sealed {
		message, err = s.unwrapSealed(flags, ec, seq, data)
	} else {
		message, err = s.unwrapSigned(flags, ec, seq, data)
	}

	if err != nil {
		return nil, err
	}

	// RFC2743 §1.2.8 (INFO / FULL): a message that is refused doesn't change the state, so the next one can still be
	// verified.
	s.recvSeqNum = (seq + 1) & s.seqMask
	s.recvSeqSet = true
	s.received++

	return message, nil
}

func (s *SecurityLayerSession) unwrapRFC1964(token []byte) ([]byte, error) {
	message, sealed, seq, err := unwrapRFC1964(token, s.key, s.isInitiator)
	if err != nil {
		return nil, err
	}

	// ASVS v5.0.0-12.3.1 (L2 / FULL): a peer cannot fall back to messages that aren't encrypted when encryption was
	// negotiated.
	if !sealed && s.layer == SecurityLayerConfidentiality {
		return nil, fmt.Errorf("wrap token does not match the negotiated %s security layer: it is not sealed", s.layer)
	}

	// ASVS v5.0.0-4.1.5 (L3 / PARTIAL): a message that is replayed, reordered or missing is detected. The number of the
	// first one is only checked with InitialReceiveSequenceNumber, which spnego gives.
	//
	// RFC1964 §1.2.1.2 (RECOMMENDED / NONE): the caller should be able to turn off detection. It is always on.
	if expected := uint32(s.recvSeqNum); s.recvSeqSet && seq != expected { //nolint:gosec // G115: the numbers of RFC 1964 have 32 bits.
		return nil, fmt.Errorf("wrap token sequence number %d is out of sequence, expected %d", seq, expected)
	}

	s.recvSeqNum = uint64(seq) + 1
	s.recvSeqSet = true
	s.received++

	return message, nil
}

func (s *SecurityLayerSession) unwrapSigned(flags byte, ec uint16, seq uint64, data []byte) ([]byte, error) {
	// ASVS v5.0.0-1.4.1 (L2 / FULL): the checksum cannot be longer than the data.
	if int(ec) > len(data) {
		return nil, fmt.Errorf("inconsistent checksum length: %d bytes of token data, checksum length is %d", len(data), ec)
	}

	token := WrapToken{
		Flags:     flags,
		EC:        ec,
		RRC:       0,
		SndSeqNum: seq,
		Payload:   data[:len(data)-int(ec)],
		Checksum:  data[len(data)-int(ec):],
	}

	// ASVS v5.0.0-4.1.5 (L3 / FULL): the checksum is verified before the message is returned.
	if ok, err := token.Verify(s.key, s.keyUsage(false)); err != nil {
		return nil, fmt.Errorf("could not verify the wrap token checksum: %w", err)
	} else if !ok {
		return nil, errors.New("wrap token checksum verification failed")
	}

	return token.Payload, nil
}

func (s *SecurityLayerSession) unwrapSealed(flags byte, ec uint16, seq uint64, data []byte) ([]byte, error) {
	// The encryption types read the confounder and the integrity hash off the ciphertext without checking that
	// there is enough of it to read.
	//
	// ASVS v5.0.0-1.4.1 (L2 / FULL): the length is checked before the data is decrypted.
	if n := s.encType.GetConfounderByteSize() + s.encType.GetHMACBitLength()/8; len(data) <= n {
		return nil, fmt.Errorf("wrap token payload of %d bytes is too short to be decrypted, expected more than %d", len(data), n)
	}

	// ASVS v5.0.0-11.3.3 (L2 / FULL): the integrity of the message is verified before it is returned.
	plaintext, err := s.encType.DecryptMessage(s.key.KeyValue, data, s.keyUsage(false))
	if err != nil {
		return nil, fmt.Errorf("could not decrypt the wrap token payload: %w", err)
	}

	trailer := int(ec) + HdrLen
	if len(plaintext) < trailer {
		return nil, fmt.Errorf("decrypted wrap token payload of %d bytes is shorter than its %d bytes of filler and header", len(plaintext), trailer)
	}

	// The copy of the header encrypted with the message binds the message to the header the token was sent with.
	//
	// ASVS v5.0.0-11.2.4 (L3 / FULL): the headers are compared in constant time.
	// ASVS v5.0.0-11.3.3 (L2 / FULL): a change to the header, which isn't encrypted itself, is detected.
	if !hmac.Equal(plaintext[len(plaintext)-HdrLen:], wrapTokenHeader(flags, ec, 0, seq)) {
		return nil, errors.New("wrap token header does not match the copy of it encrypted with the payload")
	}

	return plaintext[:len(plaintext)-trailer], nil
}

// ASVS v5.0.0-9.2.2 (L2 / FULL): each direction has a key of its own, so a message cannot be taken for one of the
// other.
//
// RFC4121 §2 (INFO / FULL): the initiator and the acceptor have a key usage each, which is the same with and without
// encryption.
func (s *SecurityLayerSession) keyUsage(sending bool) uint32 {
	if sending == s.isInitiator {
		return keyusage.GSSAPI_INITIATOR_SEAL
	}

	return keyusage.GSSAPI_ACCEPTOR_SEAL
}

func rotate(data []byte, rrc int) []byte {
	if len(data) == 0 {
		return data
	}

	n := rrc % len(data)
	if n == 0 {
		return data
	}

	rotated := make([]byte, len(data))
	copy(rotated[n:], data[:len(data)-n])
	copy(rotated[:n], data[len(data)-n:])

	return rotated
}

// RFC4121 §4.2.5 (MUST / FULL): every count is accepted, also one greater than the length of the token.
func unrotate(data []byte, rrc int) []byte {
	if len(data) == 0 {
		return data
	}

	n := rrc % len(data)
	if n == 0 {
		return data
	}

	unrotated := make([]byte, len(data))
	copy(unrotated, data[n:])               //nolint:gosec // G602: n is below the length of the data.
	copy(unrotated[len(data)-n:], data[:n]) //nolint:gosec // G602: n is below the length of the data.

	return unrotated
}

// WrapWithSASLFraming protects a message with the session's security layer and prefixes the resulting token with
// its length as a four octet integer in network byte order, which is the framing RFC 4422 section 3.7 defines for
// buffers of protected data.
//
// A security layer of SecurityLayerNone applies no framing at all, so it is an error to call this.
func (s *SecurityLayerSession) WrapWithSASLFraming(message []byte) ([]byte, error) {
	if s.layer == SecurityLayerNone {
		return nil, errors.New("SASL framing is not applied when no security layer has been negotiated")
	}

	token, err := s.Wrap(message)
	if err != nil {
		return nil, err
	}

	frame := make([]byte, SASLFrameHeaderLen+len(token))
	// RFC4422 §3.7 (INFO / FULL): the length has four octets in network byte order.
	binary.BigEndian.PutUint32(frame[:SASLFrameHeaderLen], uint32(len(token))) //nolint:gosec // G115: the length of a token, for which RFC 4422 has 32 bits.
	copy(frame[SASLFrameHeaderLen:], token)

	return frame, nil
}

// UnwrapFromSASLFraming reads one buffer of protected data framed as described in RFC 4422 section 3.7 from the
// reader and returns the message it protects. The reader must be positioned at the start of the length prefix and
// is read up to the end of the buffer it announces.
//
// A security layer of SecurityLayerNone applies no framing at all, so it is an error to call this.
func (s *SecurityLayerSession) UnwrapFromSASLFraming(r io.Reader) ([]byte, error) {
	if s.layer == SecurityLayerNone {
		return nil, errors.New("SASL framing is not applied when no security layer has been negotiated")
	}

	var header [SASLFrameHeaderLen]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, fmt.Errorf("could not read the SASL buffer length: %w", err)
	}

	n := binary.BigEndian.Uint32(header[:])

	limit := uint32(MaxSASLBufferSize)
	if s.maxReceiveBufferSize > 0 {
		limit = uint32(min(uint64(s.maxReceiveBufferSize), math.MaxUint32))
	}

	// ASVS v5.0.0-1.4.2 (L2 / FULL): the length is compared as an unsigned number, before it is converted.
	// ASVS v5.0.0-15.2.2 (L2 / FULL): memory is only allocated for a message up to the limit.
	//
	// RFC4422 §6.1.5 (MUST / FULL): the length is checked before memory is allocated for it.
	if n > limit {
		return nil, fmt.Errorf("SASL buffer of %d bytes exceeds the maximum buffer size of %d bytes", n, limit)
	}

	token := make([]byte, n)
	if _, err := io.ReadFull(r, token); err != nil {
		// The end of the stream is only expected between two buffers.
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}

		return nil, fmt.Errorf("could not read the SASL buffer: %w", err)
	}

	return s.Unwrap(token)
}

// SecureConn is a [net.Conn] that applies a SASL security layer to everything written to and read from the
// connection it wraps. Data written is protected and framed as described in RFC 4422 section 3.7, and data read is
// unframed and verified.
//
// A connection is safe for concurrent use to the extent [net.Conn] is: one reader and one writer at a time.
//
// The connection is closed when a message can't be verified, protected or completely written, and every later Read and
// Write then returns that error.
//
// ASVS v5.0.0-12.3.1 (L2 / PARTIAL): a connection without TLS is encrypted if the session has
// SecurityLayerConfidentiality, but not with the other layers.
type SecureConn struct {
	conn    net.Conn
	session *SecurityLayerSession

	// ASVS v5.0.0-15.4.1 (L3 / FULL): what is left of a message is only read and changed while this lock is held.
	rmu     sync.Mutex
	readBuf []byte
	frame   frameReader

	// ASVS v5.0.0-15.4.1 (L3 / FULL): messages are written in the order of their sequence numbers.
	wmu sync.Mutex

	emu sync.Mutex
	err error
}

type frameReader struct {
	conn net.Conn
	buf  []byte
	off  int
	err  error

	// An error that came with data is returned when more is needed, as the connection may not return it again.
	pending error
}

func (r *frameReader) Read(b []byte) (int, error) {
	if r.off < len(r.buf) {
		n := copy(b, r.buf[r.off:])
		r.off += n

		return n, nil
	}

	if r.pending != nil {
		r.err, r.pending = r.pending, nil

		return 0, r.err
	}

	n, err := r.conn.Read(b)
	r.buf = append(r.buf, b[:n]...)
	r.off = len(r.buf)

	if n > 0 {
		r.pending = err

		return n, nil
	}

	r.err = err

	return 0, err
}

func (r *frameReader) restart() {
	r.off, r.err = 0, nil
}

func (r *frameReader) truncated() bool {
	return errors.Is(r.err, io.EOF) && len(r.buf) > 0
}

// NewSecureConn returns a connection that protects the traffic of the connection provided with the security layer
// of the session provided. The session must have been created for the end of the GSS-API context this side of the
// connection holds.
//
// A session with a security layer of SecurityLayerNone passes the traffic of the connection straight through, so a
// caller does not need to know which layer was negotiated to use this.
//
// Note that MS-ADTS section 5.1.1.1 forbids a SASL security layer on a connection that is already protected by TLS
// and an Active Directory domain controller rejects such a connection, even though RFC 4513 section 3.1 permits the
// combination and other directory servers accept it.
func NewSecureConn(conn net.Conn, session *SecurityLayerSession) *SecureConn {
	return &SecureConn{
		conn:    conn,
		session: session,
		frame:   frameReader{conn: conn},
	}
}

func (c *SecureConn) fail(err error) error {
	c.emu.Lock()
	defer c.emu.Unlock()

	if c.err == nil {
		c.err = err
		// RFC4422 §3.7 (SHOULD / FULL): the connection is closed as with Close, so what was written before is still sent.
		_ = c.conn.Close()
	}

	return c.err
}

func (c *SecureConn) failure() error {
	c.emu.Lock()
	defer c.emu.Unlock()

	return c.err
}

// Read reads the next of the data protected by the peer into b. It can be called again after a deadline has passed, and
// goes on where it stopped.
func (c *SecureConn) Read(b []byte) (int, error) {
	if c.session.Layer() == SecurityLayerNone {
		// ASVS v5.0.0-12.3.1 (L2 / SCOPE): nothing is encrypted with SecurityLayerNone. Only use it over TLS.
		return c.conn.Read(b)
	}

	c.rmu.Lock()
	defer c.rmu.Unlock()

	if err := c.failure(); err != nil {
		return 0, err
	}

	for len(c.readBuf) == 0 {
		c.frame.restart()

		message, err := c.session.UnwrapFromSASLFraming(&c.frame)
		if err != nil {
			if c.frame.err != nil && !c.frame.truncated() {
				if failure := c.failure(); failure != nil {
					return 0, failure
				}

				return 0, err
			}

			// ASVS v5.0.0-16.5.3 (L2 / FULL): nothing is read or written after a message that fails.
			// RFC4422 §3.7 (MUST / FULL): the connection is closed if a buffer cannot be decoded.
			// RFC4422 §3.7 (SHOULD / FULL): it is closed if a length is over the maximum.
			// RFC4422 §6.1.1 (SHOULD / FULL): it is closed if the integrity is lost.
			// RFC4422 §6.1.5 (SHOULD / FULL): it is closed if a buffer is too large.
			// RFC4752 §3.3 (MUST / FULL): a message that fails is fatal, as the connection can't be used after it.
			return 0, c.fail(err)
		}

		c.frame.buf = nil
		c.readBuf = message
	}

	n := copy(b, c.readBuf)
	c.readBuf = c.readBuf[n:]

	return n, nil
}

// Write protects b and writes it to the connection. Data longer than the maximum buffer size the session was
// negotiated with is written as several buffers of protected data. The connection can't be used again after a deadline has
// passed, as the peer may have received a part of a buffer.
func (c *SecureConn) Write(b []byte) (int, error) {
	if c.session.Layer() == SecurityLayerNone {
		// ASVS v5.0.0-12.3.1 (L2 / SCOPE): nothing is encrypted with SecurityLayerNone. Only use it over TLS.
		return c.conn.Write(b)
	}

	c.wmu.Lock()
	defer c.wmu.Unlock()

	if err := c.failure(); err != nil {
		return 0, err
	}

	limit := c.session.WrapSizeLimit()

	var written int

	for written < len(b) {
		message := b[written:]
		if limit > 0 && len(message) > limit {
			message = message[:limit]
		}

		frame, err := c.session.WrapWithSASLFraming(message)
		if err != nil {
			// RFC4422 §3.7 (MUST / FULL): the connection is closed if data cannot be protected.
			return written, c.fail(err)
		}

		if _, err = c.conn.Write(frame); err != nil {
			return written, c.fail(err)
		}

		written += len(message)
	}

	return written, nil
}

// Close closes the connection.
func (c *SecureConn) Close() error {
	return c.conn.Close()
}

// LocalAddr returns the local network address of the connection.
func (c *SecureConn) LocalAddr() net.Addr {
	return c.conn.LocalAddr()
}

// RemoteAddr returns the remote network address of the connection.
func (c *SecureConn) RemoteAddr() net.Addr {
	return c.conn.RemoteAddr()
}

// SetDeadline sets the read and write deadlines of the connection.
//
// ASVS v5.0.0-13.2.6 (L3 / SCOPE): there is no timeout unless the application sets one here.
func (c *SecureConn) SetDeadline(t time.Time) error {
	return c.conn.SetDeadline(t)
}

// SetReadDeadline sets the read deadline of the connection.
func (c *SecureConn) SetReadDeadline(t time.Time) error {
	return c.conn.SetReadDeadline(t)
}

// SetWriteDeadline sets the write deadline of the connection.
func (c *SecureConn) SetWriteDeadline(t time.Time) error {
	return c.conn.SetWriteDeadline(t)
}

var (
	_ net.Conn = (*SecureConn)(nil)
)
