// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package pac

import (
	"bytes"
	"fmt"
	"unicode/utf16"

	"github.com/go-krb5/x/rpc/mstypes"
)

// UPNDNSInfo implements https://msdn.microsoft.com/en-us/library/dd240468.aspx
type UPNDNSInfo struct {
	UPNLength           uint16 // An unsigned 16-bit integer in little-endian format that specifies the length, in bytes, of the UPN field.
	UPNOffset           uint16 // An unsigned 16-bit integer in little-endian format that contains the offset to the beginning of the buffer, in bytes, from the beginning of the UPN_DNS_INFO structure.
	DNSDomainNameLength uint16
	DNSDomainNameOffset uint16
	Flags               uint32
	UPN                 string
	DNSDomain           string
}

// Unmarshal bytes into the UPN_DNSInfo struct.
//
// ASVS v5.0.0-1.5.2 (L2 / FULL): the data is only decoded to this fixed type.
func (k *UPNDNSInfo) Unmarshal(b []byte) (err error) {
	// The UPN_DNS_INFO structure is a simple structure that is not NDR-encoded.
	r := mstypes.NewReader(bytes.NewReader(b))

	k.UPNLength, err = r.Uint16()
	if err != nil {
		return err
	}

	k.UPNOffset, err = r.Uint16()
	if err != nil {
		return err
	}

	k.DNSDomainNameLength, err = r.Uint16()
	if err != nil {
		return err
	}

	k.DNSDomainNameOffset, err = r.Uint16()
	if err != nil {
		return err
	}

	// MS-PAC §2.10 (MUST / FULL): the bits that are not defined are ignored.
	// MS-PAC §2.10 (INFO / NONE): the SAM name and the SID that follow when the S flag is set are not read.
	k.Flags, err = r.Uint32()
	if err != nil {
		return err
	}

	// MS-PAC §2.10 (INFO / FULL): the UPN and the DNS domain name are read from their offsets as little-endian UTF-16.
	if k.UPN, err = utf16StringAt(b, k.UPNOffset, k.UPNLength, "UPN"); err != nil {
		return err
	}

	if k.DNSDomain, err = utf16StringAt(b, k.DNSDomainNameOffset, k.DNSDomainNameLength, "DNS domain name"); err != nil {
		return err
	}

	return nil
}

// ASVS v5.0.0-1.4.1 (L2 / FULL): a string has to lie within the data.
// ASVS v5.0.0-1.4.2 (L2 / FULL): the offset and length have 16 bits, and are added as larger numbers.
func utf16StringAt(b []byte, offset, length uint16, name string) (string, error) {
	if int(offset)+int(length) > len(b) {
		return "", fmt.Errorf("UPN_DNS_INFO %s lies outside the buffer: offset %d, length %d, buffer is %d bytes",
			name, offset, length, len(b))
	}

	r := mstypes.NewReader(bytes.NewReader(b[offset : int(offset)+int(length)]))
	s := make([]uint16, length/2)

	for i := range s {
		u, err := r.Uint16()
		if err != nil {
			return "", err
		}

		s[i] = u
	}

	return string(utf16.Decode(s)), nil
}
