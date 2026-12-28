// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
)

var errInvalidDuration = errors.New("invalid time duration")

var errUnresolvableToken = errors.New("the token names an MIT krb5 installation directory")
