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

const (
	// SASLFrameHeaderLen is the length of the length prefix that precedes each buffer of protected data as
	// described in RFC 4422 section 3.7.
	SASLFrameHeaderLen = 4
	// MaxSASLBufferSize is the largest buffer of protected data that will be read from the network by a session
	// that has no maximum buffer size of its own.
	//
	// ASVS v5.0.0-15.2.2: The size of a message from the network is always limited.
	MaxSASLBufferSize = 1 << 24
)

// SecurityLayerSession applies a negotiated SASL security layer to the messages of an established GSS-API context.
//
// Messages are protected as RFC 4121 Wrap tokens using the context's session key, and the sequence numbers of the
// tokens sent and received are tracked so that reordered, replayed and dropped messages are rejected. The tokens are those
// of RFC 1964 and RFC 4757 for the encryption types that UsesRFC1964Tokens reports.
//
// A session is safe for concurrent use. Callers that wrap messages from more than one goroutine must, however, put
// the resulting tokens on the wire in the order they were produced, otherwise the receiver rejects them as out of
// sequence. SecureConn does this for its callers.
type SecurityLayerSession struct {
	key           types.EncryptionKey
	encType       etype.EType
	layer         SecurityLayer
	isInitiator   bool
	maxBufferSize int

	acceptorSubkey bool
	rotateTrailer  bool
	dceStyle       bool

	// rfc1964Overhead is only set for the encryption types that UsesRFC1964Tokens reports.
	rfc1964Overhead int

	// ASVS v5.0.0-15.4.1: Shared state is synchronized. The sequence numbers are only accessed while holding this lock.
	mu         sync.Mutex
	sendSeqNum uint64
	recvSeqNum uint64
	recvSeqSet bool
	sendSeqSet bool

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
// MISS ASVS v5.0.0-11.3.4: A keystream should never be used twice. An application that uses this option can encrypt two
// messages with the same one.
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
// MISS ASVS v5.0.0-11.3.3: Messages should be protected from modification. An application that uses this option cannot
// detect that they are replayed or reflected.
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
// The option is only accepted with the AES encryption types of RFC 3962 and RFC 8009. Neither Windows nor MIT krb5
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
// Like RotateTrailer, the option is only accepted with the AES encryption types of RFC 3962 and RFC 8009.
func DCEStyle() SecurityLayerOption {
	return func(s *SecurityLayerSession) {
		s.rotateTrailer = true
		s.dceStyle = true
	}
}

func rotatableEType(id int32) bool {
	switch id {
	case etypeID.AES128_CTS_HMAC_SHA1_96, etypeID.AES256_CTS_HMAC_SHA1_96,
		etypeID.AES128_CTS_HMAC_SHA256_128, etypeID.AES256_CTS_HMAC_SHA384_192:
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
// length prefix of RFC 4422 section 3.7. Zero means unlimited.
//
// To encrypt with an RC4-HMAC key, both InitialSendSequenceNumber and InitialReceiveSequenceNumber have to be given and
// have to differ. ErrSharedKeystream is returned otherwise, see AllowSharedKeystream. Messages can't be only signed with
// such a key, and ErrReplayableIntegrity is returned for the integrity layer, see AllowReplayableIntegrity.
func NewSecurityLayerSession(key types.EncryptionKey, layer SecurityLayer, isInitiator bool, maxBufferSize int, opts ...SecurityLayerOption) (*SecurityLayerSession, error) {
	switch layer {
	case SecurityLayerNone, SecurityLayerIntegrity, SecurityLayerConfidentiality:
	default:
		return nil, fmt.Errorf("invalid security layer: %d", byte(layer))
	}

	if maxBufferSize < 0 {
		return nil, fmt.Errorf("invalid maximum buffer size: %d", maxBufferSize)
	}

	// ASVS v5.0.0-9.1.2, v5.0.0-11.3.2: Only encryption types that are registered are used.
	et, err := crypto.GetEType(key.KeyType)
	if err != nil {
		return nil, fmt.Errorf("could not get the encryption type of the session key: %w", err)
	}

	s := &SecurityLayerSession{
		key:           key,
		encType:       et,
		layer:         layer,
		isInitiator:   isInitiator,
		maxBufferSize: maxBufferSize,
	}

	for _, opt := range opts {
		opt(s)
	}

	if s.rotateTrailer && !rotatableEType(key.KeyType) {
		return nil, fmt.Errorf("the RotateTrailer and DCEStyle token layouts are only supported with the encryption types of RFC 3962 and RFC 8009, not encryption type %d", key.KeyType)
	}

	if UsesRFC1964Tokens(key.KeyType) {
		if s.rfc1964Overhead, err = rfc1964Overhead(key); err != nil {
			return nil, err
		}
	}

	if s.sharesKeystream() && !s.allowSharedKeystream {
		// ASVS v5.0.0-11.3.4: A session that would use the same keystream for two messages is refused by default.
		return nil, ErrSharedKeystream
	}

	if s.layer == SecurityLayerIntegrity && isRC4(key.KeyType) && !s.allowReplayableIntegrity {
		// ASVS v5.0.0-11.3.3: A session that couldn't detect replayed messages is refused by default.
		return nil, ErrReplayableIntegrity
	}

	if o := s.tokenOverhead(); maxBufferSize > 0 && maxBufferSize <= o {
		return nil, fmt.Errorf("maximum buffer size %d is too small: a %s token of encryption type %d has an overhead of %d bytes", maxBufferSize, layer, key.KeyType, o)
	}

	return s, nil
}

// sharesKeystream reports whether the messages of both ends could be encrypted with the same keystream from the first on.
// The sequence numbers of RFC 4757 Section 7.3 have 32 bits.
func (s *SecurityLayerSession) sharesKeystream() bool {
	if s.layer != SecurityLayerConfidentiality || !isRC4(s.key.KeyType) {
		return false
	}

	return !s.sendSeqSet || !s.recvSeqSet || uint32(s.sendSeqNum) == uint32(s.recvSeqNum) //nolint:gosec // G115: see above.
}

// isRC4 reports whether the encryption type is one of RFC 4757.
func isRC4(id int32) bool {
	return id == etypeID.RC4_HMAC || id == etypeID.RC4_HMAC_EXP
}

// Layer returns the security layer the session applies.
func (s *SecurityLayerSession) Layer() SecurityLayer {
	return s.layer
}

// MaxBufferSize returns the largest buffer of protected data the session produces and accepts, excluding the length
// prefix of RFC 4422 section 3.7. Zero means unlimited.
func (s *SecurityLayerSession) MaxBufferSize() int {
	return s.maxBufferSize
}

// WrapSizeLimit returns the largest message Wrap will accept without exceeding the session's maximum buffer size.
// It returns zero when the session has no maximum buffer size.
func (s *SecurityLayerSession) WrapSizeLimit() int {
	if s.maxBufferSize <= 0 {
		return 0
	}

	return s.maxBufferSize - s.tokenOverhead()
}

// tokenOverhead returns the largest number of octets Wrap adds to a message.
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
// ASVS v5.0.0-4.1.5, v5.0.0-11.3.3: Every message has a keyed checksum or authenticated encryption of its own.
func (s *SecurityLayerSession) Wrap(message []byte) ([]byte, error) {
	if s.layer == SecurityLayerNone {
		// MISS ASVS v5.0.0-12.3.1: Connections should be encrypted. Messages aren't protected at all when
		// SecurityLayerNone was negotiated, so use it only with TLS.
		return message, nil
	}

	if message == nil {
		message = []byte{}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	flags := byte(0)
	if !s.isInitiator {
		flags |= FlagSentByAcceptor
	}

	if s.acceptorSubkey {
		flags |= FlagAcceptorSubkey
	}

	var (
		token []byte
		err   error
	)

	switch {
	case UsesRFC1964Tokens(s.key.KeyType):
		token, err = wrapRFC1964(message, s.key, !s.isInitiator, s.layer == SecurityLayerConfidentiality, uint32(s.sendSeqNum)) //nolint:gosec // G115: the numbers of RFC 1964 have 32 bits.
	case s.layer == SecurityLayerConfidentiality:
		token, err = s.wrapSealed(flags|FlagSealed, message)
	default:
		// MISS ASVS v5.0.0-12.3.1: Connections should be encrypted. With SecurityLayerIntegrity the messages are signed
		// but can be read.
		token, err = s.wrapSigned(flags, message)
	}

	if err != nil {
		return nil, err
	}

	if s.maxBufferSize > 0 && len(token) > s.maxBufferSize {
		return nil, fmt.Errorf("wrap token of %d bytes exceeds the maximum buffer size of %d bytes", len(token), s.maxBufferSize)
	}

	// ASVS v5.0.0-11.3.4: A sequence number is only used once.
	//
	// MISS ASVS v5.0.0-11.3.4, v5.0.0-1.4.2: The number isn't checked for a wrap around. The tokens of RFC 1964 only
	// have 32 bits of it, so after 2^32 messages an RC4 keystream repeats.
	s.sendSeqNum++

	return token, nil
}

// wrapSigned builds the integrity protected Wrap token of RFC 4121 section 4.2.4, {header | message | checksum},
// where the EC field of the header holds the length of the checksum.
func (s *SecurityLayerSession) wrapSigned(flags byte, message []byte) ([]byte, error) {
	token := WrapToken{
		Flags:     flags,
		EC:        uint16(s.encType.GetHMACBitLength() / 8),
		RRC:       0,
		SndSeqNum: s.sendSeqNum,
		Payload:   message,
	}

	if s.rotateTrailer {
		token.RRC = token.EC
	}

	if err := token.SetCheckSum(s.key, s.keyUsage(true)); err != nil {
		return nil, fmt.Errorf("could not compute the wrap token checksum: %w", err)
	}

	return token.Marshal()
}

// wrapSealed builds the confidentiality protected Wrap token of RFC 4121 section 4.2.4,
// {header | encrypt(message | filler | header)}, where the EC field of the header holds the length of the filler and
// the RRC field of the encrypted copy of the header is zeroed.
func (s *SecurityLayerSession) wrapSealed(flags byte, message []byte) ([]byte, error) {
	ec := s.fillerLen(len(message))
	if s.dceStyle && ec == 0 {
		// Windows rejects a DCE style token whose EC is zero, so MIT krb5 fills one cipher block instead.
		ec = s.encType.GetCypherBlockBitLength() / 8
	}

	ec16, cksumLen := uint16(ec), uint16(s.encType.GetHMACBitLength()/8) //nolint:gosec // G115: both are a few octets.
	header := wrapTokenHeader(flags, ec16, 0, s.sendSeqNum)

	// The filler octets are left as the zero value of the slice.
	plaintext := make([]byte, len(message)+ec+HdrLen)
	copy(plaintext, message)
	copy(plaintext[len(message)+ec:], header)

	// ASVS v5.0.0-11.3.3: The message and the header are encrypted and their integrity is protected.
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

// fillerLen returns the number of filler octets to insert between the message and the copy of the header of a
// confidentiality protected Wrap token so that no crypto-system residue remains after decryption, as required by
// RFC 4121 section 4.2.4.
//
// RFC 3961 encryption zero pads the confounder and the plaintext up to a multiple of the message block size of the
// encryption type and decryption does not remove that padding. Aligning the plaintext to the message block size
// therefore stops any padding from being added. Encryption types whose message block size is a single octet, which
// is every type using ciphertext stealing along with RC4, never pad and need no filler.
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
func (s *SecurityLayerSession) Unwrap(token []byte) ([]byte, error) {
	if s.layer == SecurityLayerNone {
		return token, nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	// ASVS v5.0.0-15.2.2: The size of a message is limited to what was negotiated.
	if s.maxBufferSize > 0 && len(token) > s.maxBufferSize {
		return nil, fmt.Errorf("wrap token of %d bytes exceeds the maximum buffer size of %d bytes", len(token), s.maxBufferSize)
	}

	if UsesRFC1964Tokens(s.key.KeyType) {
		return s.unwrapRFC1964(token)
	}

	// ASVS v5.0.0-1.4.1: The length is checked before the header is read.
	if len(token) < HdrLen {
		return nil, fmt.Errorf("wrap token of %d bytes is shorter than the %d byte header", len(token), HdrLen)
	}

	if !bytes.Equal(token[0:2], getGssWrapTokenId()[:]) {
		return nil, fmt.Errorf("wrong Token ID. Expected %s, was %s",
			hex.EncodeToString(getGssWrapTokenId()[:]), hex.EncodeToString(token[0:2]))
	}

	if token[3] != FillerByte {
		return nil, fmt.Errorf("unexpected filler byte: expecting 0xFF, was %s", hex.EncodeToString(token[3:4]))
	}

	flags := token[2]

	// Each end of the context only ever receives tokens emitted by the other end.
	//
	// ASVS v5.0.0-9.2.2: A message cannot be reflected to its sender.
	if fromAcceptor := flags&FlagSentByAcceptor != 0; fromAcceptor != s.isInitiator {
		if s.isInitiator {
			return nil, errors.New("expected acceptor flag is not set: expecting a token from the acceptor, not the initiator")
		}

		return nil, errors.New("unexpected acceptor flag is set: not expecting a token from the acceptor")
	}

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
	// ASVS v5.0.0-12.3.1: A peer cannot fall back to messages that aren't encrypted when encryption was negotiated.
	if !sealed && s.layer == SecurityLayerConfidentiality {
		return nil, fmt.Errorf("wrap token does not match the negotiated %s security layer: sealed flag is %t", s.layer, sealed)
	}

	ec := binary.BigEndian.Uint16(token[4:6])
	rrc := binary.BigEndian.Uint16(token[6:8])
	seq := binary.BigEndian.Uint64(token[8:16])

	// ASVS v5.0.0-4.1.5: Messages that are replayed, reordered or missing are detected.
	if s.recvSeqSet && seq != s.recvSeqNum {
		return nil, fmt.Errorf("wrap token sequence number %d is out of sequence, expected %d", seq, s.recvSeqNum)
	}

	data := token[HdrLen:]

	rotation := int(rrc)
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

	s.recvSeqNum = seq + 1
	s.recvSeqSet = true

	return message, nil
}

func (s *SecurityLayerSession) unwrapRFC1964(token []byte) ([]byte, error) {
	message, sealed, seq, err := unwrapRFC1964(token, s.key, s.isInitiator)
	if err != nil {
		return nil, err
	}

	// ASVS v5.0.0-12.3.1: A peer cannot fall back to messages that aren't encrypted when encryption was negotiated.
	if !sealed && s.layer == SecurityLayerConfidentiality {
		return nil, fmt.Errorf("wrap token does not match the negotiated %s security layer: it is not sealed", s.layer)
	}

	// ASVS v5.0.0-4.1.5: Messages that are replayed, reordered or missing are detected.
	if expected := uint32(s.recvSeqNum); s.recvSeqSet && seq != expected { //nolint:gosec // G115: the numbers of RFC 1964 have 32 bits.
		return nil, fmt.Errorf("wrap token sequence number %d is out of sequence, expected %d", seq, expected)
	}

	s.recvSeqNum = uint64(seq) + 1
	s.recvSeqSet = true

	return message, nil
}

// unwrapSigned splits {message | checksum} apart and verifies the checksum over the message and the token header.
func (s *SecurityLayerSession) unwrapSigned(flags byte, ec uint16, seq uint64, data []byte) ([]byte, error) {
	// ASVS v5.0.0-1.4.1: The checksum cannot be longer than the data.
	if int(ec) > len(data) {
		return nil, fmt.Errorf("inconsistent checksum length: %d bytes of token data, checksum length is %d", len(data), ec)
	}

	token := WrapToken{
		Flags:     flags,
		EC:        ec,
		RRC:       0,
		SndSeqNum: seq,
		Payload:   data[:len(data)-int(ec)],
		CheckSum:  data[len(data)-int(ec):],
	}

	// ASVS v5.0.0-11.3.3: The checksum is verified before the message is used.
	if ok, err := token.Verify(s.key, s.keyUsage(false)); err != nil {
		return nil, fmt.Errorf("could not verify the wrap token checksum: %w", err)
	} else if !ok {
		return nil, errors.New("wrap token checksum verification failed")
	}

	return token.Payload, nil
}

// unwrapSealed decrypts the token payload and strips the filler and the copy of the header that RFC 4121
// section 4.2.4 appends to the message before encryption.
func (s *SecurityLayerSession) unwrapSealed(flags byte, ec uint16, seq uint64, data []byte) ([]byte, error) {
	// The encryption types read the confounder and the integrity hash off the ciphertext without checking that
	// there is enough of it to read.
	//
	// ASVS v5.0.0-1.4.1: The length is checked before the data is decrypted.
	if n := s.encType.GetConfounderByteSize() + s.encType.GetHMACBitLength()/8; len(data) <= n {
		return nil, fmt.Errorf("wrap token payload of %d bytes is too short to be decrypted, expected more than %d", len(data), n)
	}

	// ASVS v5.0.0-11.3.3: The integrity of the message is verified before it is used.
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
	// ASVS v5.0.0-11.2.4, v5.0.0-11.3.3: The header, which isn't encrypted, cannot be changed. The comparison is in
	// constant time.
	if !hmac.Equal(plaintext[len(plaintext)-HdrLen:], wrapTokenHeader(flags, ec, 0, seq)) {
		return nil, errors.New("wrap token header does not match the copy of it encrypted with the payload")
	}

	return plaintext[:len(plaintext)-trailer], nil
}

// keyUsage returns the key usage of RFC 4121 section 2 for a Wrap token being sent or received.
//
// ASVS v5.0.0-9.2.2, v5.0.0-11.3.4: Each direction has other keys, derived from the key usage.
func (s *SecurityLayerSession) keyUsage(sending bool) uint32 {
	if sending == s.isInitiator {
		return keyusage.GSSAPI_INITIATOR_SEAL
	}

	return keyusage.GSSAPI_ACCEPTOR_SEAL
}

// rotate performs the right rotation the RRC field of a Wrap token records, as described in RFC 4121
// Section 4.2.5. A sender may choose any count, including one longer than the data itself.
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

// unrotate reverses the right rotation the RRC field of a Wrap token records, as described in RFC 4121
// section 4.2.5. A receiver has to cope with any rotation count, including one longer than the data itself.
func unrotate(data []byte, rrc int) []byte {
	if len(data) == 0 {
		return data
	}

	n := rrc % len(data)
	if n == 0 {
		return data
	}

	unrotated := make([]byte, len(data))
	copy(unrotated, data[n:])
	copy(unrotated[len(data)-n:], data[:n])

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
	binary.BigEndian.PutUint32(frame[:SASLFrameHeaderLen], uint32(len(token)))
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
	if s.maxBufferSize > 0 {
		limit = uint32(s.maxBufferSize)
	}

	// ASVS v5.0.0-1.4.2, v5.0.0-15.2.2: The length from the peer is checked before memory is allocated for it.
	if n > limit {
		return nil, fmt.Errorf("SASL buffer of %d bytes exceeds the maximum buffer size of %d bytes", n, limit)
	}

	token := make([]byte, n)
	if _, err := io.ReadFull(r, token); err != nil {
		return nil, fmt.Errorf("could not read the SASL buffer: %w", err)
	}

	return s.Unwrap(token)
}

// SecureConn is a net.Conn that applies a SASL security layer to everything written to and read from the
// connection it wraps. Data written is protected and framed as described in RFC 4422 section 3.7, and data read is
// unframed and verified.
//
// A connection is safe for concurrent use to the extent net.Conn is: one reader and one writer at a time.
//
// ASVS v5.0.0-12.3.1: A connection without TLS is encrypted with this when confidentiality was negotiated.
type SecureConn struct {
	conn    net.Conn
	session *SecurityLayerSession

	// ASVS v5.0.0-15.4.1: The buffer is only accessed while holding this lock.
	rmu     sync.Mutex
	readBuf []byte

	// ASVS v5.0.0-15.4.1: Messages are written in the order of their sequence numbers.
	wmu sync.Mutex
}

var _ net.Conn = (*SecureConn)(nil)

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
	}
}

// Read reads the next of the data protected by the peer into b.
func (c *SecureConn) Read(b []byte) (int, error) {
	if c.session.Layer() == SecurityLayerNone {
		// MISS ASVS v5.0.0-12.3.1: Connections should be encrypted. Data isn't protected at all when SecurityLayerNone
		// was negotiated, so use it only with TLS.
		return c.conn.Read(b)
	}

	c.rmu.Lock()
	defer c.rmu.Unlock()

	for len(c.readBuf) == 0 {
		message, err := c.session.UnwrapFromSASLFraming(c.conn)
		if err != nil {
			return 0, err
		}

		c.readBuf = message
	}

	n := copy(b, c.readBuf)
	c.readBuf = c.readBuf[n:]

	return n, nil
}

// Write protects b and writes it to the connection. Data longer than the maximum buffer size the session was
// negotiated with is written as several buffers of protected data.
func (c *SecureConn) Write(b []byte) (int, error) {
	if c.session.Layer() == SecurityLayerNone {
		// MISS ASVS v5.0.0-12.3.1: Connections should be encrypted. Data isn't protected at all when SecurityLayerNone
		// was negotiated, so use it only with TLS.
		return c.conn.Write(b)
	}

	if len(b) == 0 {
		return 0, nil
	}

	c.wmu.Lock()
	defer c.wmu.Unlock()

	limit := c.session.WrapSizeLimit()

	var written int

	for written < len(b) {
		message := b[written:]
		if limit > 0 && len(message) > limit {
			message = message[:limit]
		}

		frame, err := c.session.WrapWithSASLFraming(message)
		if err != nil {
			return written, err
		}

		if _, err = c.conn.Write(frame); err != nil {
			return written, err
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
// ASVS v5.0.0-13.2.6: The caller can set timeouts.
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
