// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package mit

import (
	"github.com/go-krb5/krb5/test/interop/internal/suite"
)

var implementation = suite.Implementation{
	Name:   "mit",
	ETypes: suite.MITETypes,
	KDC:    true,
	FAST:   true,
	SPAKE:  true,
	PKINIT: true, AnonymousPKINIT: true, PKINITCurves: true, PKINITGroups: true, PKINITKeyDerivation: true,
	Passwords:   true,
	CCache:      true,
	Aliases:     true,
	Transited:   true,
	S4U2Self:    true,
	MechListMIC: true,
}
