// SPDX-FileCopyrightText: 2018 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package kadmin

// Protocol version numbers for the kpasswd request message.
const (
	// VersionChangePassword is the protocol version number of the original Kerberos change password protocol. The
	// KRB_PRIV user data of such a request is the new password in the clear and the KDC changes the password of the
	// principal that the AP_REQ ticket was issued to.
	VersionChangePassword uint16 = 0x0001

	// VersionSetPassword is the protocol version number of the set password protocol defined by RFC 3244. The
	// KRB_PRIV user data of such a request is a marshaled ChangePasswdData and the KDC sets the password of the
	// principal named by its targname, which requires the requestor to be authorized to administer that principal.
	VersionSetPassword uint16 = 0xff80
)

// replyHeaderLen is the width of the fixed part of a kpasswd reply: the message length, the protocol version
// number and the AP-REP length, each a two octet big-endian integer. RFC 3244 Section 2.
const replyHeaderLen = 6

// resultCodeLen is the width of the result code that begins the user data of a kpasswd reply. RFC 3244 Section 2.
const resultCodeLen = 2
