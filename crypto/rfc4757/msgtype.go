// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package rfc4757

import "encoding/binary"

// UsageToMSMsgType converts Kerberos key usage numbers to Microsoft message type encoded as a little-endian four byte slice.
//
// RFC 4757 Section 3 lists T=8 for key usage 9, the TGS-REP encrypted with the authenticator subkey. That is an error in
// the document: verified erratum 2562 corrects it to 9, https://www.rfc-editor.org/errata/eid2562, which is what Active
// Directory, MIT krb5 and Samba use.
func UsageToMSMsgType(usage uint32) []byte {
	// Translate usage numbers to the Microsoft T numbers.
	switch usage {
	case 3:
		usage = 8
	case 23:
		usage = 13
	}

	// Now convert to bytes.
	tb := make([]byte, 4)

	binary.LittleEndian.PutUint32(tb, usage)

	return tb
}
