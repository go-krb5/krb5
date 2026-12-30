// SPDX-FileCopyrightText: 2018 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package pac

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/go-krb5/x/rpc/mstypes"
	"github.com/go-krb5/x/rpc/ndr"
)

// NTLMSupplementalCred implements NTLM_SUPPLEMENTAL_CREDENTIAL, MS-PAC Section 2.6.4:
// https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/39f588d6-21e3-4e09-a9f2-d8f7b9b998bf
//
// ASVS v5.0.0-11.4.2 (L2 / NONE): these are LM and NT hashes, which have no salt or stretching and can be used like the
// password itself. MS-PAC fixes them.
type NTLMSupplementalCred struct {
	Version    uint32 // A 32-bit unsigned integer that defines the credential version.This field MUST be 0x00000000.
	Flags      uint32
	LMPassword []byte // A 16-element array of unsigned 8-bit integers that define the LM OWF. The LMPassword member MUST be ignored if the L flag is not set in the Flags member.
	NTPassword []byte // A 16-element array of unsigned 8-bit integers that define the NT OWF. The NTPassword member MUST be ignored if the N flag is not set in the Flags member.
}

// Unmarshal converts the bytes provided into a NTLMSupplementalCred.
//
// ASVS v5.0.0-1.5.2 (L2 / FULL): the data is only decoded to this fixed type.
func (c *NTLMSupplementalCred) Unmarshal(b []byte) (err error) {
	// If this fails, the hashes of an earlier call must not be left with the new flags.
	c.LMPassword, c.NTPassword = nil, nil

	r := mstypes.NewReader(bytes.NewReader(b))

	c.Version, err = r.Uint32()
	if err != nil {
		return err
	}

	// ASVS v5.0.0-2.2.1 (L1 / FULL): only the known version of the format is accepted.
	// MS-PAC §2.6.4 (MUST / FULL): a version other than zero is refused.
	if c.Version != 0 {
		err = errors.New("NTLMSupplementalCred version is not zero")
		return
	}

	// MS-PAC §2.6.4 (MUST / NONE): flags with neither the L nor the N flag are accepted.
	// MS-PAC §2.6.4 (MUST / FULL): the other bits are ignored.
	c.Flags, err = r.Uint32()
	if err != nil {
		return err
	}

	// Both hashes are always there. The one whose flag is not set "MUST be ignored".
	lm, err := r.ReadBytes(16)
	if err != nil {
		return err
	}

	nt, err := r.ReadBytes(16)
	if err != nil {
		return err
	}

	// MS-PAC §2.6.4 (MUST / FULL): a hash whose flag is not set is ignored.
	if isFlagSet(c.Flags, NTLMSupCredLMOWF) {
		c.LMPassword = lm
	}

	if isFlagSet(c.Flags, NTLMSupCredNTOWF) {
		c.NTPassword = nt
	}

	return nil
}

func isFlagSet(f uint32, i uint32) bool {
	return i < 32 && f&(1<<(31-i)) != 0
}

// SECPKGSupplementalCred implements Microsoft's SECPKG_SUPPLEMENTAL_CRED.
//
// Reference: https://msdn.microsoft.com/en-us/library/cc237956.aspx
//
// MS-PAC §2.6.3 (MUST / PARTIAL): the name of the package, the size and the credentials are decoded, but the size is
// not compared with the length of the credentials.
type SECPKGSupplementalCred struct {
	PackageName mstypes.RPCUnicodeString

	CredentialSize uint32

	// Credentials is a ptr. Size is the value of CredentialSize.
	Credentials []uint8 `ndr:"pointer,conformant"`
}

// Unmarshal converts the bytes provided into a SECPKGSupplementalCred.
//
// ASVS v5.0.0-1.5.2 (L2 / FULL): the data is only decoded to this fixed type.
func (c *SECPKGSupplementalCred) Unmarshal(b []byte) (err error) {
	dec := ndr.NewDecoder(bytes.NewReader(b))

	err = dec.Decode(c)
	if err != nil {
		err = fmt.Errorf("error unmarshalling SECPKGSupplementalCred: %w", err)
	}

	return
}
