// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package gssapi

import (
	"crypto/md5" //nolint:gosec // RFC 1964 §1.1.1 fixes MD5 as the channel bindings digest. It is a protocol constant, not a collision resistance claim, and cannot be substituted without breaking interoperability.
	"encoding/binary"
)

// ChannelBinding is the GSS-API channel bindings structure of RFC 2744 Section 3.11. It binds a security context to
// the transport channel underneath it so that a credential captured on one channel cannot be replayed on another.
//
// For the TLS binding types of RFC 5929 and RFC 9266 the address fields are left unset and everything is carried in
// ApplicationData. Use NewChannelBindingTLSServerEndPoint, NewChannelBindingTLSExporter or
// NewChannelBindingTLSUnique rather than populating this struct directly.
//
// A nil *ChannelBinding means "no channel bindings" and is safe to use with either method.
//
// RFC5554 §4 (SHOULD / FULL): this is the structure in Go, with the same five fields.
// RFC2744 §3.11 (INFO / FULL): this is the structure in Go, with the same five fields.
type ChannelBinding struct {
	InitiatorAddrType uint32
	InitiatorAddress  []byte
	AcceptorAddrType  uint32
	AcceptorAddress   []byte
	ApplicationData   []byte
}

// Bytes returns the channel bindings marshaled as described by RFC 1964 Section 1.1.1, with every integer in
// little-endian order. The length prefix of a field is written even when that field is empty.
//
// Each field must be no longer than 4294967295 octets, the limit RFC 4121 Section 4.1.1.2 places on interoperable
// channel binding buffers, because the length prefix is four octets wide. No TLS binding type comes close: the
// longest is tls-server-end-point over a SHA-512 signed certificate, at 85 octets.
//
// It returns nil if the receiver is nil.
func (c *ChannelBinding) Bytes() []byte {
	if c == nil {
		return nil
	}

	b := make([]byte, 0, channelBindingFields*channelBindingFieldLen+
		len(c.InitiatorAddress)+len(c.AcceptorAddress)+len(c.ApplicationData))

	// RFC4121 §4.1.1.2 (MUST / FULL): integers and lengths have four octets in little-endian order. The length of an
	// empty field is included too.
	// RFC1964 §1.1.1 (MUST / FULL): integers and lengths have four octets in little-endian order. The length of an
	// empty field is included too.
	b = binary.LittleEndian.AppendUint32(b, c.InitiatorAddrType)
	b = appendChannelBindingField(b, c.InitiatorAddress)
	b = binary.LittleEndian.AppendUint32(b, c.AcceptorAddrType)
	b = appendChannelBindingField(b, c.AcceptorAddress)
	b = appendChannelBindingField(b, c.ApplicationData)

	return b
}

// Bnd returns the MD5 hash of the marshaled channel bindings. This is the Bnd field of the GSS-API authenticator
// checksum described by RFC 4121 Section 4.1.1, which occupies bytes 4 to 19 of that checksum.
//
// It returns the zero value if the receiver is nil, which is how RFC 4121 encodes the absence of channel bindings.
//
// ASVS v5.0.0-11.4.1 (L1 / NONE): RFC 4121 fixes MD5 for channel bindings. The encryption of the authenticator protects
// the result.
// ASVS v5.0.0-11.4.3 (L2 / NONE): MD5 isn't collision resistant, so two bindings can be made to have the same hash. RFC
// 4121 fixes it.
func (c *ChannelBinding) Bnd() [16]byte {
	if c == nil {
		// RFC4121 §4.1.1.2 (MUST / FULL): the field is zero without channel bindings.
		// RFC1964 §1.1.1 (MUST / FULL): the field is zero without channel bindings.
		return [16]byte{}
	}

	return md5.Sum(c.Bytes()) //nolint:gosec // See the package level rationale on the md5 import.
}

func appendChannelBindingField(b, field []byte) []byte {
	//nolint:gosec // G115: len cannot exceed math.MaxUint32 here for any channel binding that RFC 4121 Section
	// 4.1.1.2 considers interoperable, and on a 32 bit platform int cannot exceed it at all. Reaching this would
	// require a single field over 4GiB; the longest TLS binding type is 85 octets.
	//
	// ASVS v5.0.0-1.4.2 (L2 / NONE): the length isn't checked, so a field over 4 GiB would get a wrong one. Only the
	// application can cause this.
	//
	// RFC4121 §4.1.1.2 (MAY / NONE): a field over 4 GiB isn't refused. Its length is truncated.
	b = binary.LittleEndian.AppendUint32(b, uint32(len(field)))

	return append(b, field...)
}
