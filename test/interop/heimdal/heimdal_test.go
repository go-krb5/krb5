// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package heimdal

import (
	"testing"

	"github.com/go-krb5/krb5/test/interop/internal/suite"
)

func TestInterop(t *testing.T) {
	suite.Run(t, suite.Implementation{
		Name:              "heimdal",
		ETypes:            suite.EveryEType,
		KDC:               true,
		FAST:              true,
		PKINIT:            true,
		NonconformingFAST: true,
		Passwords:         true,
		CCache:            true,
		Aliases:           true,
		S4U2Self:          true,
		S4U2Proxy:         true,
		MechListMIC:       true,
		PasswordOverUDP:   true,
		StartsAtZero:      true,
		LongMIC:           true,
	})
}
