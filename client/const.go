// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2018 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package client

const (
	// ASVS v5.0.0-15.2.2 (L2 / FULL): a KDC can't have the client allocate more than 1 MiB, where the header could ask
	// for 2 GiB.
	maxKDCReply = 1 << 20

	tcpLengthReserved = 1 << 31

	maxUDPReply = 65535

	lengthHeaderLen = 4

	tgsName = "krbtgt"
)

// Kpasswd server response codes.
//
// RFC3244 §2 (INFO / FULL): the result codes are those of the RFC. 0xFFFF has no constant and is a failure like the
// others.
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
