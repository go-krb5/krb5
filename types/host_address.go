// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package types

// Reference: https://www.ietf.org/rfc/rfc4120.txt
// Section: 5.2.5.

import (
	"bytes"
	"fmt"
	"net"
	"slices"
	"strings"

	"github.com/go-krb5/krb5/iana/addrtype"
)

// HostAddresses implements RFC 4120 type: https://tools.ietf.org/html/rfc4120#section-5.2.5
type HostAddresses []HostAddress

// HostAddress implements RFC 4120 type: https://tools.ietf.org/html/rfc4120#section-5.2.5
//
// RFC4120 §5.2.5 (INFO / FULL): an address has a type and its octets, which are kept as received.
type HostAddress struct {
	AddrType int32  `asn1:"explicit,tag:0"`
	Address  []byte `asn1:"explicit,tag:1"`
}

// DirectionalHostAddress returns the directional address of RFC 4120 Section 7.1, which stands for the party that sends a
// KRB_SAFE or KRB_PRIV message where it has no network address to give: either the one that sent the KRB_AP_REQ or the one
// that received it. https://www.rfc-editor.org/rfc/rfc4120#section-7.1
//
// RFC4120 §7.1 (SHOULD / FULL): the address is 0 for the sender of the KRB_AP_REQ and 1 for its receiver.
func DirectionalHostAddress(initiator bool) HostAddress {
	a := HostAddress{AddrType: addrtype.Directional, Address: make([]byte, 4)}

	if !initiator {
		a.Address[3] = 1
	}

	return a
}

// GetHostAddress returns a HostAddress struct from a string in the format <hostname>:<port>.
func GetHostAddress(s string) (HostAddress, error) {
	var h HostAddress

	cAddr, _, err := net.SplitHostPort(s)
	if err != nil {
		return h, fmt.Errorf("invalid format of client address: %w", err)
	}

	ip := net.ParseIP(cAddr)

	var ht int32

	switch {
	case ip.To4() != nil:
		ht = addrtype.IPv4
		ip = ip.To4()
	// MS-KILE §3.1.5.6 (SHOULD / FULL): IPv6 addresses are supported.
	case ip.To16() != nil:
		ht = addrtype.IPv6
		ip = ip.To16()
	default:
		return h, fmt.Errorf("could not determine client's address types: %w", err)
	}

	h = HostAddress{
		AddrType: ht,
		Address:  ip,
	}

	return h, nil
}

// GetAddress returns a string representation of the HostAddress. IPv4, IPv6 and NetBIOS addresses are supported, which
// are the octets of the address itself: https://www.rfc-editor.org/rfc/rfc4120#section-7.1
func (h *HostAddress) GetAddress() (string, error) {
	switch {
	// ASVS v5.0.0-2.2.1 (L1 / FULL): the length of the address has to be the one of its type.
	case h.AddrType == addrtype.IPv4 && len(h.Address) == net.IPv4len,
		h.AddrType == addrtype.IPv6 && len(h.Address) == net.IPv6len:
		return net.IP(h.Address).String(), nil
	case h.AddrType == addrtype.NetBios && len(h.Address) == netBIOSLength:
		// The name is padded with spaces, and a zero octet can take the place of the last one.
		//
		// RFC4120 §7.1 (MUST / PARTIAL): the last octet of a NetBIOS address has to be NUL, but one with something else
		// there is accepted too.
		return strings.TrimRight(string(h.Address), " \x00"), nil
	default:
		return "", fmt.Errorf("address of type %d and %d octets has no known string representation", h.AddrType, len(h.Address))
	}
}

// LocalHostAddresses returns a HostAddresses struct for the local machines interface IP addresses.
//
// Loopback, unspecified and IPv6 link-local addresses are left out. RFC 4120 Section 7.1 says that these IPv6 addresses
// "MUST NOT appear in any Kerberos PDU", and that the IPv4 loopback address SHOULD NOT.
func LocalHostAddresses() (ha HostAddresses, err error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return ha, err
	}

	for _, iface := range ifs {
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
			// Interface is either loopback of not up.
			continue
		}

		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}

		for _, addr := range addrs {
			var ip net.IP

			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}

			var a HostAddress

			if ip.To16() == nil || !permittedHostAddress(ip) {
				continue
			}

			if ip.To4() != nil {
				// Is IPv4.
				a.AddrType = addrtype.IPv4
				a.Address = ip.To4()
			} else {
				a.AddrType = addrtype.IPv6
				a.Address = ip.To16()
			}

			ha = append(ha, a)
		}
	}

	return ha, nil
}

// RFC4120 §7.1 (MUST / FULL): the unspecified, loopback and IPv6 link-local addresses of this host are left out.
// RFC4120 §7.1 (SHOULD / FULL): the IPv4 loopback address is left out.
func permittedHostAddress(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsUnspecified() {
		return false
	}

	return ip.To4() != nil || !ip.IsLinkLocalUnicast()
}

// HostAddressesFromNetIPs returns a HostAddresses type from a slice of [net.IP].
//
// RFC4120 §7.1 (MUST / PARTIAL): unspecified, loopback and IPv6 link-local addresses are not left out. Those of
// extra_addresses, or of a host that a ticket is forwarded to, are sent when they are given.
func HostAddressesFromNetIPs(ips []net.IP) (ha HostAddresses) {
	for _, ip := range ips {
		ha = append(ha, HostAddressFromNetIP(ip))
	}

	return ha
}

// HostAddressFromNetIP returns a HostAddress type from a [net.IP].
func HostAddressFromNetIP(ip net.IP) HostAddress {
	// RFC4120 §7.1 (MUST / FULL): an IPv4-mapped IPv6 address becomes one of type 2.
	if ip.To4() != nil {
		// Is IPv4.
		return HostAddress{
			AddrType: addrtype.IPv4,
			Address:  ip.To4(),
		}
	}

	return HostAddress{
		AddrType: addrtype.IPv6,
		Address:  ip.To16(),
	}
}

// HostAddressesEqual tests if two HostAddress slices are equal.
func HostAddressesEqual(h, a []HostAddress) bool {
	if len(h) != len(a) {
		return false
	}

	for _, e := range a {
		var found bool

		if slices.ContainsFunc(h, e.Equal) {
			found = true
		}

		if !found {
			return false
		}
	}

	return true
}

// HostAddressesContains tests if a HostAddress is contained in a HostAddress slice.
func HostAddressesContains(h []HostAddress, a HostAddress) bool {
	for _, e := range h {
		if e.Equal(a) {
			return true
		}
	}

	return false
}

// Equal tests if the HostAddress is equal to another HostAddress provided.
//
// ASVS v5.0.0-15.3.5 (L2 / FULL): the type is compared as well as the octets, so addresses of different types aren't
// equal.
func (h *HostAddress) Equal(a HostAddress) bool {
	if h.AddrType != a.AddrType {
		return false
	}

	return bytes.Equal(h.Address, a.Address)
}

// Contains tests if a HostAddress is contained within the HostAddresses struct.
func (h *HostAddresses) Contains(a HostAddress) bool {
	for _, e := range *h {
		if e.Equal(a) {
			return true
		}
	}

	return false
}

// Equal tests if a HostAddress slice is equal to the HostAddresses struct.
func (h *HostAddresses) Equal(a []HostAddress) bool {
	if len(*h) != len(a) {
		return false
	}

	for _, e := range a {
		if !h.Contains(e) {
			return false
		}
	}

	return true
}
