// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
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

	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/types"
)

// https://msdn.microsoft.com/en-us/library/cc237931.aspx

// CredentialsInfo implements https://msdn.microsoft.com/en-us/library/cc237953.aspx
type CredentialsInfo struct {
	// A 32-bit unsigned integer in little-endian format that defines the version. MUST be 0x00000000.
	Version uint32

	EType uint32

	// Key usage number for encryption: KERB_NON_KERB_SALT (16).
	PACCredentialDataEncrypted []byte

	PACCredentialData CredentialData
}

// Unmarshal bytes into the CredentialsInfo struct.
//
// ASVS v5.0.0-1.5.2 (L2 / FULL): the data is only decoded to this fixed type.
func (c *CredentialsInfo) Unmarshal(b []byte, k types.EncryptionKey) (err error) {
	// The CredentialsInfo structure is a simple structure that is not NDR-encoded.
	r := mstypes.NewReader(bytes.NewReader(b))

	c.Version, err = r.Uint32()
	if err != nil {
		return err
	}

	// ASVS v5.0.0-2.2.1 (L1 / FULL): only the known version of the format is accepted.
	// MS-PAC §2.6.1 (MUST / FULL): a version other than zero is refused.
	if c.Version != 0 {
		err = errors.New("credentials info version is not zero")
		return
	}

	c.EType, err = r.Uint32()
	if err != nil {
		return err
	}

	c.PACCredentialDataEncrypted, err = r.ReadBytes(len(b) - 8)
	if err != nil {
		err = fmt.Errorf("error reading PAC Credetials Data: %w", err)
		return
	}

	err = c.DecryptEncPart(k)
	if err != nil {
		err = fmt.Errorf("error decrypting PAC Credentials Data: %w", err)
		return
	}

	return
}

// DecryptEncPart decrypts the encrypted part of the CredentialsInfo.
//
// ASVS v5.0.0-11.3.3 (L2 / FULL): the integrity of the credentials is verified before they are decoded.
func (c *CredentialsInfo) DecryptEncPart(k types.EncryptionKey) error {
	// ASVS v5.0.0-9.1.2 (L1 / FULL): a key is only used with its own encryption type.
	// MS-PAC §2.6.1 (MUST / PARTIAL): the encryption type has to be the one of the key, but is not limited to the list
	// of MS-PAC. The DES types of that list are not implemented.
	if k.KeyType != int32(c.EType) { //nolint:gosec // G115: the same 32 bits, which MS-PAC has as a signed number.
		return fmt.Errorf("key provided is not the correct type. Type needed: %d, type provided: %d", c.EType, k.KeyType)
	}

	// MS-PAC §2.6.1 (INFO / FULL): the data is decrypted with the AS reply key given by the caller and the key usage
	// KERB_NON_KERB_SALT.
	pt, err := crypto.DecryptMessage(c.PACCredentialDataEncrypted, k, keyusage.KERB_NON_KERB_SALT)
	if err != nil {
		return err
	}

	err = c.PACCredentialData.Unmarshal(pt)
	if err != nil {
		return err
	}

	return nil
}

// CredentialData implements https://msdn.microsoft.com/en-us/library/cc237952.aspx
//
// MS-PAC §2.6.2 (INFO / PARTIAL): the array has the length that NDR gives it, which is not compared with the count.
type CredentialData struct {
	CredentialCount uint32

	// Size is the value of CredentialCount.
	Credentials []SECPKGSupplementalCred `ndr:"conformant"`
}

// Unmarshal converts the bytes provided into a CredentialData type.
//
// ASVS v5.0.0-1.5.2 (L2 / FULL): the data is only decoded to this fixed type.
func (c *CredentialData) Unmarshal(b []byte) (err error) {
	dec := ndr.NewDecoder(bytes.NewReader(b))

	err = dec.Decode(c)
	if err != nil {
		err = fmt.Errorf("error unmarshalling PAC_CREDENTIAL_DATA: %w", err)
	}

	return
}
