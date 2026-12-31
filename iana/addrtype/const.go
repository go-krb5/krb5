// SPDX-FileCopyrightText: 2018 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package addrtype

// Address type IDs.
//
// RFC4120 §7.5.3 (INFO / FULL): the address types are those of the RFC.
const (
	IPv4          int32 = 2
	Directional   int32 = 3
	ChaosNet      int32 = 5
	XNS           int32 = 6
	ISO           int32 = 7
	DECNETPhaseIV int32 = 12
	AppleTalkDDP  int32 = 16
	NetBios       int32 = 20
	IPv6          int32 = 24
)
