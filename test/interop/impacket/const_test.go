// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package impacket

import (
	"github.com/go-krb5/krb5/service"

	"github.com/go-krb5/krb5/test/interop/internal/suite"
)

var implementation = suite.Implementation{
	Name:                  "impacket",
	ETypes:                []string{suite.AES256, suite.AES128, suite.RC4},
	CCache:                true,
	WithoutAcceptor:       true,
	WithoutDelegation:     true,
	WithoutChannelBinding: true,
	WithoutIntegrityOnly:  true,
	WithoutMICs:           true,
	IgnoresReplays:        true,
	Acceptor:              []func(*service.Settings){service.AssertAcceptorSubkey(true), service.AcceptUnframedAPReq(true)},
}
