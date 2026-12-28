// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package rfc8009

const (
	defaultIterations       = 32768
	s2kParamsZeroIterations = 1 << 32
	s2kParamsHexLen         = 8
	kerberosLabel           = "kerberos"
	labelSuffixKe           = 0xAA
	prfLabel                = "prf"
)
