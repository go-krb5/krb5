// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package sspirs

import (
	"testing"

	"github.com/go-krb5/krb5/service"

	"github.com/go-krb5/krb5/test/interop/internal/suite"
)

func TestInterop(t *testing.T) {
	suite.Run(t, suite.Implementation{
		Name:                  "sspi-rs",
		ETypes:                []string{suite.AES256, suite.AES128},
		WithoutLegacyMessages: true,
		WithoutDelegation:     true,
		WithoutCache:          true,
		WithoutMICs:           true,
		IgnoresDelegation:     true,
		IgnoresBindings:       true,
		IgnoresReplays:        true,
		Acceptor:              []func(*service.Settings){service.IgnoreNetBIOSTicketAddresses(true), service.AssertAcceptorSubkey(true)},
	})
}
