// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package pac

import (
	"bytes"
	"fmt"

	"github.com/go-krb5/x/rpc/mstypes"
	"github.com/go-krb5/x/rpc/ndr"
)

// Claims reference: https://msdn.microsoft.com/en-us/library/hh553895.aspx

// DeviceClaimsInfo implements https://msdn.microsoft.com/en-us/library/hh554226.aspx
type DeviceClaimsInfo struct {
	ClaimsSetMetadata mstypes.ClaimsSetMetadata
	ClaimsSet         mstypes.ClaimsSet
}

// Unmarshal bytes into the ClientClaimsInfo struct.
//
// ASVS v5.0.0-1.5.2 (L2 / FULL): the data is only decoded to this fixed type.
func (k *DeviceClaimsInfo) Unmarshal(b []byte) (err error) {
	dec := ndr.NewDecoder(bytes.NewReader(b))
	m := new(mstypes.ClaimsSetMetadata)

	err = dec.Decode(m)
	if err != nil {
		err = fmt.Errorf("error unmarshalling ClientClaimsInfo ClaimsSetMetadata: %w", err)
		return
	}

	k.ClaimsSetMetadata = *m

	// MS-PAC §2.13 (INFO / PARTIAL): claims which are not compressed or compressed with XPRESS Huffman are decoded.
	// LZNT1 and plain XPRESS are not supported.
	k.ClaimsSet, err = k.ClaimsSetMetadata.ClaimsSet()
	if err != nil {
		err = fmt.Errorf("error unmarshalling ClientClaimsInfo ClaimsSet: %w", err)
	}

	return
}
