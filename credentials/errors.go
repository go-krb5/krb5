// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package credentials

import (
	"errors"
)

var errKCMNoCache = errors.New("no credentials cache found")
