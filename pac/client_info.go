// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package pac

import (
	"bytes"

	"github.com/go-krb5/x/rpc/mstypes"
)

// ClientInfo implements https://msdn.microsoft.com/en-us/library/cc237951.aspx
type ClientInfo struct {
	// A FILETIME structure in little-endian format that contains the Kerberos initial ticket-granting ticket TGT authentication time.
	ClientID mstypes.FileTime

	// An unsigned 16-bit integer in little-endian format that specifies the length, in bytes, of the Name field.
	NameLength uint16

	// An array of 16-bit Unicode characters in little-endian format that contains the client's account name.
	Name string
}

// Unmarshal bytes into the ClientInfo struct.
//
// ASVS v5.0.0-1.5.2 (L2 / FULL): the data is only decoded to this fixed type.
// MS-PAC §2.7 (INFO / FULL): the time, the length and the name are read as little-endian values.
func (k *ClientInfo) Unmarshal(b []byte) (err error) {
	// The PAC_CLIENT_INFO structure is a simple structure that is not NDR-encoded.
	r := mstypes.NewReader(bytes.NewReader(b))

	k.ClientID, err = r.FileTime()
	if err != nil {
		return err
	}

	k.NameLength, err = r.Uint16()
	if err != nil {
		return err
	}

	// ASVS v5.0.0-1.4.1 (L2 / FULL): a length beyond the end of the data is an error.
	k.Name, err = r.UTF16String(int(k.NameLength))

	return
}
