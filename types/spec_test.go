// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package types

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/go-krb5/krb5/iana/addrtype"
	"github.com/go-krb5/krb5/iana/nametype"
)

// RFC 4120 Section 7.1.
func TestHostAddressGetAddress(t *testing.T) {
	testCases := []struct {
		name     string
		have     HostAddress
		expected string
		err      string
	}{
		{"ShouldFormatIPv4", HostAddress{addrtype.IPv4, []byte{192, 0, 2, 1}}, "192.0.2.1", ""},
		{"ShouldFormatIPv6", HostAddress{addrtype.IPv6, net.ParseIP("2001:db8::1")}, "2001:db8::1", ""},
		{"ShouldFormatNetBIOS", HostAddress{addrtype.NetBios, []byte("WORKSTATION     ")}, "WORKSTATION", ""},
		{"ShouldRefuseIPv4OfOtherLength", HostAddress{addrtype.IPv4, []byte{192, 0, 2}}, "", "address of type 2 and 3 octets has no known string representation"},
		{"ShouldRefuseDirectional", DirectionalHostAddress(true), "", "address of type 3 and 4 octets has no known string representation"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := tc.have.GetAddress()
			assert.Equal(t, tc.expected, actual)

			if tc.err == "" {
				assert.NoError(t, err)
			} else {
				assert.EqualError(t, err, tc.err)
			}
		})
	}
}

// RFC 4120 Section 7.1.
func TestDirectionalHostAddress(t *testing.T) {
	testCases := []struct {
		name     string
		have     bool
		expected []byte
	}{
		{"ShouldBeZeroForInitiator", true, []byte{0, 0, 0, 0}},
		{"ShouldBeOneForAcceptor", false, []byte{0, 0, 0, 1}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, HostAddress{AddrType: addrtype.Directional, Address: tc.expected}, DirectionalHostAddress(tc.have))
		})
	}
}

// RFC 4120 Section 7.1.
func TestPermittedHostAddress(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected bool
	}{
		{"ShouldPermitIPv4", "192.0.2.1", true},
		{"ShouldPermitIPv6", "2001:db8::1", true},
		{"ShouldRefuseIPv4Loopback", "127.0.0.1", false},
		{"ShouldRefuseIPv6Loopback", "::1", false},
		{"ShouldRefuseIPv6Unspecified", "::", false},
		{"ShouldRefuseIPv6LinkLocal", "fe80::1", false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, permittedHostAddress(net.ParseIP(tc.have)))
		})
	}
}

// RFC 4120 Section 6.2.
func TestNewServicePrincipalName(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected PrincipalName
	}{
		{"ShouldNameServiceOfHost", "HTTP/www.example.com", PrincipalName{nametype.KRB_NT_SRV_HST, []string{"HTTP", "www.example.com"}}},
		{"ShouldNameServiceInstance", "ldap/dc.example.com/example.com", PrincipalName{nametype.KRB_NT_SRV_INST, []string{"ldap", "dc.example.com", "example.com"}}},
		{"ShouldNamePrincipal", "service", PrincipalName{nametype.KRB_NT_PRINCIPAL, []string{"service"}}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, NewServicePrincipalName(tc.have))
		})
	}
}
