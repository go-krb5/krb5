// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package credentials

import (
	"time"
)

const (
	headerFieldTagKDCOffset = 1
)

const (
	// AttributeKeyADCredentials assigned number for AD credentials.
	AttributeKeyADCredentials = "krb5AttributeKeyADCredentials" //nolint:gosec // G101: the name of an attribute.
	// AttributeKeyDelegatedCredentials assigned number for a credential delegated by the client.
	AttributeKeyDelegatedCredentials = "krb5AttributeKeyDelegatedCredentials" //nolint:gosec // G101: the name of an attribute.
)

const (
	kcmOpGetPrincipal    uint16 = 8
	kcmOpGetCredUUIDList uint16 = 9
	kcmOpGetCredByUUID   uint16 = 10
	kcmOpGetDefaultCache uint16 = 20
)

const (
	kcmUUIDLen = 16
	// ASVS v5.0.0-1.4.2, v5.0.0-15.2.2: The size of a reply is limited before memory is allocated for it.
	kcmMaxReply = 10 << 20 // As MIT krb5 bounds replies.
	// ASVS v5.0.0-13.2.6: Connections have a timeout.
	kcmTimeout           = 10 * time.Second
	kcmErrNoCache uint32 = 0x96c73ac3
)
