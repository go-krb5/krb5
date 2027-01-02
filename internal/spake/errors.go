// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package spake

import "errors"

var (
	errNotChallenge = errors.New("the SPAKE message of the KDC is not a challenge")
	errSecondFactor = errors.New("the KDC requires a second factor, which is not supported")
)
