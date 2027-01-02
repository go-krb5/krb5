// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package samba

import (
	"github.com/go-krb5/krb5/test/interop/internal/suite"
)

const (
	partnerRealm   = "PARTNER.TEST"
	partnerService = "HTTP/web.partner.test"
)

var implementation = suite.Implementation{
	Name:      "samba",
	ETypes:    []string{suite.AES256, suite.AES128, suite.RC4},
	KDC:       true,
	FAST:      true,
	PKINIT:    true,
	Passwords: true,
	CCache:    true,
	S4U2Self:  true,
	S4U2Proxy: true,
	PAC:       true,
}
