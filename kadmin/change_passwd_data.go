// SPDX-FileCopyrightText: 2018 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package kadmin

import (
	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/asn1tools"
	"github.com/go-krb5/krb5/types"
)

// ChangePasswdData is the payload to a password change message.
//
// RFC3244 §2 (INFO / FULL): the name and realm of the target are optional.
// MS-KILE §3.1.5.12 (INFO / FULL): the target is always given to set a password. A client changes its own password with
// the older version of the protocol, which has no target.
type ChangePasswdData struct {
	NewPasswd []byte              `asn1:"explicit,tag:0"`
	TargName  types.PrincipalName `asn1:"explicit,optional,tag:1"`
	TargRealm string              `asn1:"general,optional,explicit,tag:2"`
}

// Marshal ChangePasswdData into a byte slice.
func (c *ChangePasswdData) Marshal() ([]byte, error) {
	b, err := asn1tools.Marshal(*c)
	if err != nil {
		return []byte{}, err
	}

	return b, nil
}

// Unmarshal bytes b into the ChangePasswdData struct.
//
// ASVS v5.0.0-1.5.2 (L2 / FULL): the data is only decoded to this fixed type.
func (c *ChangePasswdData) Unmarshal(b []byte) error {
	_, err := asn1.Unmarshal(b, c)

	return err
}
