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

// S4UDelegationInfo implements https://msdn.microsoft.com/en-us/library/cc237944.aspx
//
// MS-PAC §2.9 (MUST / PARTIAL): the target and the services are decoded, but the number of services is not compared
// with TransitedListSize.
type S4UDelegationInfo struct {
	// The name of the principal to whom the application can forward the ticket.
	S4U2proxyTarget mstypes.RPCUnicodeString

	TransitedListSize uint32

	// List of all services that have been delegated through by this client and subsequent services or servers.. Size is value of TransitedListSize.
	S4UTransitedServices []mstypes.RPCUnicodeString `ndr:"pointer,conformant"`
}

// Unmarshal bytes into the S4UDelegationInfo struct.
//
// ASVS v5.0.0-1.5.2 (L2 / FULL): the data is only decoded to this fixed type.
func (k *S4UDelegationInfo) Unmarshal(b []byte) (err error) {
	dec := ndr.NewDecoder(bytes.NewReader(b))

	err = dec.Decode(k)
	if err != nil {
		err = fmt.Errorf("error unmarshalling S4UDelegationInfo: %w", err)
	}

	return
}
