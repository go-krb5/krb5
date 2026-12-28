// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package pac_test

// ntlmHasNTHash is the N flag of MS-PAC Section 2.6.4.
const ntlmHasNTHash uint32 = 2

const (
	mitPACInfoTypeLogonInfo  uint32 = 1
	mitPACInfoTypeServerSig  uint32 = 6
	mitPACInfoTypeKDCSig     uint32 = 7
	mitPACInfoTypeClientInfo uint32 = 10
)
