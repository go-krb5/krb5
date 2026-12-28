// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2018 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2019 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package gssapi

const (
	confounderLen = 8

	rc4UsageMIC = 15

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

const channelBindingFieldLen = 4

const channelBindingFields = 5

// Channel binding type names as registered by RFC 5929 and RFC 9266. Each appears in the application data followed
// by a colon and the binding data itself.
const (
	ChannelBindingTypeTLSServerEndPoint = "tls-server-end-point"
	ChannelBindingTypeTLSUnique         = "tls-unique"
	ChannelBindingTypeTLSExporter       = "tls-exporter"
)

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

var channelBindingExporterContext = []byte{}

var statusDescriptions = map[int]string{ //nolint:gosec // G101: descriptions of the status codes.
	StatusBadBindings:         "channel binding mismatch",
	StatusBadMech:             "unsupported mechanism requested",
	StatusBadName:             "invalid name provided",
	StatusBadNameType:         "name of unsupported type provided",
	StatusBadStatus:           "invalid input status selector",
	StatusBadSig:              "token had invalid integrity check",
	StatusBadMIC:              "preferred alias for GSS_S_BAD_SIG",
	StatusContextExpired:      "specified security context expired",
	StatusCredentialsExpired:  "expired credentials detected",
	StatusDefectiveCredential: "defective credential detected",
	StatusDefectiveToken:      "defective token detected",
	StatusFailure:             "failure, unspecified at GSS-API level",
	StatusNoContext:           "no valid security context specified",
	StatusNoCred:              "no valid credentials provided",
	StatusBadQOP:              "unsupported QOP value",
	StatusUnauthorized:        "operation unauthorized",
	StatusUnavailable:         "operation unavailable",
	StatusDuplicateElement:    "duplicate credential element requested",
	StatusNameNotMN:           "name contains multi-mechanism elements",
	StatusComplete:            "normal completion",
	StatusContinueNeeded:      "continuation call to routine required",
	StatusDuplicateToken:      "duplicate per-message token detected",
	StatusOldToken:            "timed-out per-message token detected",
	StatusUnseqToken:          "reordered (early) per-message token detected",
	StatusGapToken:            "skipped predecessor token(s) detected",
}
