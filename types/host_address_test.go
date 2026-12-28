// SPDX-FileCopyrightText: 2018 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package types

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/go-krb5/krb5/iana/addrtype"
)

func TestGetHostAddress(t *testing.T) {
	tests := []struct {
		str    string
		ipType int32
		hex    string
	}{
		{"192.168.1.100", addrtype.IPv4, "c0a80164"},
		{"127.0.0.1", addrtype.IPv4, "7f000001"},
		{"[fe80::1cf3:b43b:df29:d43e]", addrtype.IPv6, "fe800000000000001cf3b43bdf29d43e"},
	}
	for _, test := range tests {
		h, err := GetHostAddress(test.str + ":1234")
		assert.NoError(t, err)

		assert.Equal(t, test.ipType, h.AddrType)
		assert.Equal(t, test.hex, hex.EncodeToString(h.Address))
	}
}

func TestHostAddressesEqual(t *testing.T) {
	t.Parallel()

	a := HostAddress{AddrType: addrtype.IPv4, Address: []byte{127, 0, 0, 1}}
	b := HostAddress{AddrType: addrtype.IPv4, Address: []byte{127, 0, 0, 2}}

	testCases := []struct {
		name     string
		have     []HostAddress
		other    []HostAddress
		expected bool
	}{
		{name: "Same", have: []HostAddress{a, b}, other: []HostAddress{a, b}, expected: true},
		{name: "OtherOrder", have: []HostAddress{a, b}, other: []HostAddress{b, a}, expected: true},
		{name: "OtherAddress", have: []HostAddress{a}, other: []HostAddress{b}},
		{name: "OtherLength", have: []HostAddress{a}, other: []HostAddress{a, b}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.expected, HostAddressesEqual(tc.have, tc.other))
		})
	}
}
