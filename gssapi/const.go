// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2018 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2019 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package gssapi

const (
	// confounderLen is the length of the confounder of RFC 1964 Section 1.2.2.3 and RFC 4757 Section 7.3.
	confounderLen = 8

	// rc4UsageMIC is the key derivation salt of the checksum of RFC 4757 Section 7.2.
	rc4UsageMIC = 15

	// rc4UsageWrap is that of a wrap token. RFC 4757 Section 7.3 has 15 for it too, but Windows, MIT krb5, Heimdal and the
	// JDK all use 13, which is what Section 3 of the RFC translates key usage 23 to.
	rc4UsageWrap = 13
)

// Field widths and offsets of the GSS-API authenticator checksum described by RFC 4121 Section 4.1.1.
const (
	// ChecksumBndLgth is the value RFC 4121 Section 4.1.1 fixes in the four octet Lgth field at the start of the
	// checksum: the width of the Bnd field that follows it.
	ChecksumBndLgth = 16

	// ChecksumMinLen is the smallest checksum RFC 4121 Section 4.1.1 describes, holding Lgth, Bnd and Flags.
	ChecksumMinLen = 24

	// ChecksumDelegMinLen is the smallest checksum carrying delegation, adding the two octet DlgOpt and Dlgth
	// fields. RFC 4121 Section 4.1.1 requires "at least 28 octets plus Dlgth octets when GSS_C_DELEG_FLAG is set".
	ChecksumDelegMinLen = 28

	// ChecksumDlgOpt is the delegation option identifier RFC 4121 Section 4.1.1 fixes in DlgOpt.
	ChecksumDlgOpt = 1

	// ChecksumMaxDelegLen is the largest Deleg field this library will emit. The two octet Dlgth could express
	// 65535, but MIT Kerberos rejects credmsg.length+28 > KRB5_INT16_MAX in
	// lib/gssapi/krb5/init_sec_context.c, so a larger KRB_CRED is one no MIT acceptor is prepared to read. This is
	// an interoperability bound rather than a protocol one.
	//
	// ASVS v5.0.0-1.4.2: The length is limited to what fits its field.
	ChecksumMaxDelegLen = 32767 - ChecksumDelegMinLen
)

// checksumFlagMask selects the flag values RFC 4121 Section 4.1.1.1 permits in the Flags field. Everything else is
// cleared on marshalling, because that section requires it: "Undefined flag values MUST be cleared by the sender,
// and unknown flags MUST be ignored by the receiver."
//
// Two ranges survive. The low bits are the six context establishment flags Section 4.1.1.1 names. Bits 12 to 19 are
// the range it reserves "for use with legacy vendor-specific extensions to this mechanism", which is where the
// Windows flags of RFC 4757 Section 7.1 live; GSS_C_DCE_STYLE (0x1000), GSS_C_IDENTIFY_FLAG (0x2000) and
// GSS_C_EXTENDED_ERROR_FLAG (0x4000), all three of which MS-KILE Section 3.2.5.2 has a client set in this very
// field, along with GSS_C_DELEG_POLICY_FLAG (0x8000) which MIT sets. Masking those away would break interoperation
// with both, so the whole reserved range passes through even though this library defines none of it.
//
// Clearing a flag here removes nothing a peer would have acted on, since the same sentence obliges receivers to
// ignore what they do not recognise. That is what separates this from a silent downgrade: the flag had no effect
// to lose. A caller is therefore not told, and Marshal does not fail.
//
// MIT masks in the same place and for the same reason, at lib/gssapi/krb5/init_sec_context.c, though its mask is
// narrower; it enumerates the three RFC 4757 flags rather than the whole reserved range; and it then ORs in
// GSS_C_TRANS_FLAG (0x100), which this mask clears because Section 4.1.1.1 defines no such value for this field.
const checksumFlagMask = ContextFlagDeleg | ContextFlagMutual | ContextFlagReplay |
	ContextFlagSequence | ContextFlagConf | ContextFlagInteg |
	0x000FF000

// Channel binding address types for the InitiatorAddrType and AcceptorAddrType fields. RFC 2744 Section 3.11 names
// the address families those fields may carry; the numeric values are assigned by the gssapi.h header RFC 2744
// publishes in Appendix A, which is also where the GSS_C_AF_ prefixed names these mirror come from. The set below is
// the RFC 2744 families this library declares for callers building their own, non-TLS channel bindings, plus the
// MIT/Heimdal IPv6 value described below; this library itself only ever references AddressTypeUnspecified and
// AddressTypeIPv4.
//
// AddressTypeIPv6 is the exception: RFC 2744 predates IPv6 and assigns no value for it anywhere. 24 is the value MIT
// Kerberos and Heimdal both give GSS_C_AF_INET6, and is declared for interoperability with them rather than on the
// authority of the RFC.
//
// The TLS binding types of RFC 5929 and RFC 9266 use only AddressTypeUnspecified: they leave both address fields
// unset and carry everything in ApplicationData.
const (
	AddressTypeUnspecified uint32 = 0
	AddressTypeLocal       uint32 = 1
	AddressTypeIPv4        uint32 = 2
	AddressTypeDECnet      uint32 = 12
	AddressTypeIPv6        uint32 = 24
	AddressTypeNullAddr    uint32 = 255
)

// channelBindingFieldLen is the width of each address type and length field in the marshalled structure.
const channelBindingFieldLen = 4

// channelBindingFields is the number of fixed width fields in the marshalled structure: two address types and three
// lengths.
const channelBindingFields = 5

// Channel binding type names as registered by RFC 5929 and RFC 9266. Each appears in the application data followed
// by a colon and the binding data itself.
const (
	ChannelBindingTypeTLSServerEndPoint = "tls-server-end-point"
	ChannelBindingTypeTLSUnique         = "tls-unique"
	ChannelBindingTypeTLSExporter       = "tls-exporter"
)

// RFC 9266 Section 3 defines the tls-exporter binding as a TLS exporter run with this label and output length.
const (
	channelBindingExporterLabel  = "EXPORTER-Channel-Binding"
	channelBindingExporterLength = 32
)

// GSS-API context flags assigned numbers.
const (
	ContextFlagDeleg    = 1
	ContextFlagMutual   = 2
	ContextFlagReplay   = 4
	ContextFlagSequence = 8
	ContextFlagConf     = 16
	ContextFlagInteg    = 32
	ContextFlagAnon     = 64

	// ContextFlagDelegPolicy requests delegation only where the KDC has said the service may receive it, by
	// setting OK-AS-DELEGATE on the service ticket. It is not an IANA assignment: it originates with Microsoft's
	// SSPI and is implemented by MIT, and its value falls in the 4096 to 524288 range RFC 4121 Section 4.1.1.1
	// reserves for legacy vendor-specific extensions, which is why the authenticator checksum may carry it.
	ContextFlagDelegPolicy = 0x8000
)

// GSS-API status values.
const (
	StatusBadBindings = 1 << iota
	StatusBadMech
	StatusBadName
	StatusBadNameType
	StatusBadStatus
	StatusBadSig
	StatusBadMIC
	StatusContextExpired
	StatusCredentialsExpired
	StatusDefectiveCredential
	StatusDefectiveToken
	StatusFailure
	StatusNoContext
	StatusNoCred
	StatusBadQOP
	StatusUnauthorized
	StatusUnavailable
	StatusDuplicateElement
	StatusNameNotMN
	StatusComplete
	StatusContinueNeeded
	StatusDuplicateToken
	StatusOldToken
	StatusUnseqToken
	StatusGapToken
)

const (
	// MICTokenFlagSentByAcceptor - this flag indicates the sender is the context acceptor.  When not set, it indicates the sender is the context initiator.
	MICTokenFlagSentByAcceptor = 1 << iota
	// MICTokenFlagSealed - this flag indicates confidentiality is provided for.  It SHALL NOT be set in MIC tokens.
	MICTokenFlagSealed
	// MICTokenFlagAcceptorSubkey - a subkey asserted by the context acceptor is used to protect the message.
	MICTokenFlagAcceptorSubkey
)

const (
	// Length of the MIC Token's header.
	micHdrLen = 16
)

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

const (
	// HdrLen is the length of the Wrap Token's header.
	HdrLen = 16
	// FillerByte is a filler in the WrapToken structure.
	FillerByte byte = 0xFF
)

// Wrap token attribute flags as defined in RFC 4121 section 4.2.2.
const (
	// FlagSentByAcceptor is set when the token was emitted by the context acceptor.
	FlagSentByAcceptor byte = 0x01
	// FlagSealed is set when the token's payload is encrypted rather than only integrity protected.
	FlagSealed byte = 0x02
	// FlagAcceptorSubkey is set when the acceptor asserted a subkey which is the key protecting the token.
	FlagAcceptorSubkey byte = 0x04
)

// channelBindingExporterContext is the context RFC 9266 Section 3 specifies for the tls-exporter binding: "Context
// value: Zero-length string." That is a context that is present but empty, not an absent one. Go's
// ExportKeyingMaterial treats a nil context as omitted from the exporter seed entirely, which RFC 5705 (TLS 1.2)
// distinguishes from an explicit zero-length context; the two happen to coincide on TLS 1.3, whose exporter always
// hashes the context, but diverge on TLS 1.2. Keep this a non-nil, zero-length slice; do not simplify it to nil.
var channelBindingExporterContext = []byte{}
