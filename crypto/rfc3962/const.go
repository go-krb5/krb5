// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package rfc3962

const (
	// s2kParamsZeroIterations is the count RFC 3962 Section 4 assigns to a parameter of 00 00 00 00.
	s2kParamsZeroIterations = 1 << 32

	// s2kParamsHexLen is the width of the parameter in hex digits: four octets.
	s2kParamsHexLen = 8
)
