// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2018 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package client

const (
	// maxKDCReply bounds the reply this client will read from a KDC over TCP. The length prefix of RFC 4120
	// Section 7.2.2 is chosen by the peer and the largest a uint32 can express is 4GiB, so it is not allocated
	// unchecked. A reply is a ticket and its encrypted part; even an Active Directory one carrying a large PAC
	// is tens of kilobytes, so a megabyte is generous.
	//
	// ASVS v5.0.0-1.4.2, v5.0.0-15.2.2: The size of a reply is limited, so that a peer cannot have the client allocate
	// up to 4 GB.
	maxKDCReply = 1 << 20

	// tcpLengthReserved is the high bit of the TCP length prefix. RFC 4120 Section 7.2.2: "The high bit of the
	// length is reserved for future expansion and MUST currently be set to zero." RFC 5021 defines what a set
	// bit means, which this library does not implement, so a reply carrying one is refused rather than read as
	// a two gigabyte length.
	tcpLengthReserved = 1 << 31

	// maxUDPReply is the largest UDP datagram that can carry a reply. Reading into a smaller buffer discards the
	// remainder of a larger datagram silently rather than reporting it; a reply too large for a datagram is
	// answered by the KDC with KRB_ERR_RESPONSE_TOO_BIG, which sendToKDC retries over TCP.
	maxUDPReply = 65535

	// lengthHeaderLen is the width of the TCP length prefix of RFC 4120 Section 7.2.2.
	lengthHeaderLen = 4
)

// Kpasswd server response codes.
const (
	KRB5_KPASSWD_SUCCESS             = 0
	KRB5_KPASSWD_MALFORMED           = 1
	KRB5_KPASSWD_HARDERROR           = 2
	KRB5_KPASSWD_AUTHERROR           = 3
	KRB5_KPASSWD_SOFTERROR           = 4
	KRB5_KPASSWD_ACCESSDENIED        = 5
	KRB5_KPASSWD_BAD_VERSION         = 6
	KRB5_KPASSWD_INITIAL_FLAG_NEEDED = 7
)
