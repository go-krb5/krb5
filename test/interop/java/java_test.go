// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package java

import (
	"testing"

	"github.com/go-krb5/krb5/test/interop/internal/suite"
)

func TestInterop(t *testing.T) {
	suite.Run(t, suite.Implementation{
		Name:               "java",
		ETypes:             suite.EveryEType,
		LimitsETypes:       true,
		BindingAddressType: 255,
		WebClient:          true,
		WebDelegates:       true,
	})
}
