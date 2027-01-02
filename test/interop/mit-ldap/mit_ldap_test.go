// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package mitldap

import (
	"testing"

	"github.com/go-krb5/krb5/test/interop/internal/suite"
)

func TestInterop(t *testing.T) {
	suite.Run(t, suite.Implementation{
		Name:   "mit-ldap",
		ETypes: suite.MITETypes,
		KDC:    true,
		FAST:   true,
		SPAKE:  true,
		PKINIT: true, AnonymousPKINIT: true, PKINITCurves: true, PKINITGroups: true, PKINITKeyDerivation: true,
		Passwords: true,
		CCache:    true,
		Aliases:   true,
		Transited: true,
		S4U2Self:  true,
		S4U2Proxy: true,
	})
}
