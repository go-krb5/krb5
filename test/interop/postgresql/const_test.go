// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package postgresql

import (
	"github.com/go-krb5/krb5/test/interop/internal/suite"
)

const (
	postgresService = "postgres/web.interop.test"

	postgresGSSENCRequest = 80877104
	postgresProtocol      = 3 << 16
	postgresMaxToken      = 16384 - 4
)

var implementation = suite.Implementation{Name: "postgresql", ETypes: suite.EveryEType, Application: true}
