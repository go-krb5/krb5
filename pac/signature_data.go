// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package pac

import (
	"bytes"

	"github.com/go-krb5/x/rpc/mstypes"

	"github.com/go-krb5/krb5/iana/chksumtype"
)

/*
https://msdn.microsoft.com/en-us/library/cc237955.aspx

The Key Usage Value MUST be KERB_NON_KERB_CKSUM_SALT (17) [MS-KILE] (section 3.1.5.9).

Server Signature (SignatureType = 0x00000006)
https://msdn.microsoft.com/en-us/library/cc237957.aspx

KDC Signature (SignatureType = 0x00000007)
https://msdn.microsoft.com/en-us/library/dd357117.aspx
*/

// SignatureData implements https://msdn.microsoft.com/en-us/library/cc237955.aspx
type SignatureData struct {
	SignatureType  uint32 // A 32-bit unsigned integer value in little-endian format that defines the cryptographic system used to calculate the checksum. This MUST be one of the following checksum types: KERB_CHECKSUM_HMAC_MD5 (signature size = 16), HMAC_SHA1_96_AES128 (signature size = 12), HMAC_SHA1_96_AES256 (signature size = 12).
	Signature      []byte // Size depends on the type. See comment above.
	RODCIdentifier uint16 // A 16-bit unsigned integer value in little-endian format that contains the first 16 bits of the key version number ([MS-KILE] section 3.1.5.8) when the KDC is an RODC. When the KDC is not an RODC, this field does not exist.
}

// Unmarshal bytes into the SignatureData struct.
//
// ASVS v5.0.0-2.2.1 (L1 / FULL): the signature has to have the length of its type. For an unknown type it is the rest
// of the buffer.
// ASVS v5.0.0-1.5.2 (L2 / FULL): the data is only decoded to this fixed type.
func (k *SignatureData) Unmarshal(b []byte) (rb []byte, err error) {
	r := mstypes.NewReader(bytes.NewReader(b))

	k.SignatureType, err = r.Uint32()
	if err != nil {
		return rb, err
	}

	var c int

	// MS-PAC §2.8 (MUST / PARTIAL): the three types of MS-PAC have their size, but the types of RFC 8009 and RFC 6803
	// are accepted too. Any other type is read, and then refused unless it is registered.
	switch k.SignatureType {
	case chksumtype.KERB_CHECKSUM_HMAC_MD5_UNSIGNED:
		c = 16
	case uint32(chksumtype.HMAC_SHA1_96_AES128):
		c = 12
	case uint32(chksumtype.HMAC_SHA1_96_AES256):
		c = 12
	case uint32(chksumtype.HMAC_SHA256_128_AES128):
		c = 16
	case uint32(chksumtype.HMAC_SHA384_192_AES256):
		c = 24
	case uint32(chksumtype.CMAC_CAMELLIA128), uint32(chksumtype.CMAC_CAMELLIA256):
		c = 16
	default:
		// Fall back for a checksum type not listed above. c is not just the read length: it also sets
		// how many bytes are zeroed below for checksum verification. Leaving it at 0 leaves the
		// signature in the buffer the caller hashes, where the KDC hashed zeros, so the failure
		// surfaces as a bad signature rather than as an unhandled checksum type.
		//
		// The buffer is type (4) + signature (rest), so take the rest. RODCIdentifier is left unread:
		// without a known signature length, a trailing identifier cannot be told apart from signature
		// bytes. Types listed above keep their exact length and RODC handling.
		if len(b) > 4 {
			c = len(b) - 4
		}
	}

	k.Signature, err = r.ReadBytes(c)
	if err != nil {
		return rb, err
	}

	// When the KDC is not an Read Only Domain Controller (RODC), this field does not exist.
	//
	// MS-PAC §2.8 (INFO / FULL): the RODC identifier is read when there is one.
	if len(b) >= 4+c+2 {
		k.RODCIdentifier, err = r.Uint16()
		if err != nil {
			return
		}
	}

	// Create bytes with zeroed signature needed for checksum verification.
	rb = make([]byte, len(b))
	copy(rb, b)
	z := make([]byte, len(b))
	copy(rb[4:4+c], z)

	return
}
