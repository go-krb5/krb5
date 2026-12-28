// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package openldap

import (
	"github.com/go-krb5/krb5/test/interop/internal/suite"
)

const ldapCompareTrue = 6

var implementation = suite.Implementation{Name: "openldap", ETypes: suite.EveryEType, Application: true}
