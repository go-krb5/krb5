// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package pac

import (
	"bytes"
	"fmt"
	"slices"

	"github.com/go-krb5/x/rpc/mstypes"
	"github.com/go-krb5/x/rpc/ndr"
)

// KerbValidationInfo implement https://msdn.microsoft.com/en-us/library/cc237948.aspx
//
// MS-PAC §2.5 (INFO / FULL): all fields are decoded, in their order.
// MS-PAC §2.5 (MUST / FULL): the reserved fields and undefined user flags are ignored.
type KerbValidationInfo struct {
	LogOnTime              mstypes.FileTime
	LogOffTime             mstypes.FileTime
	KickOffTime            mstypes.FileTime
	PasswordLastSet        mstypes.FileTime
	PasswordCanChange      mstypes.FileTime
	PasswordMustChange     mstypes.FileTime
	EffectiveName          mstypes.RPCUnicodeString
	FullName               mstypes.RPCUnicodeString
	LogonScript            mstypes.RPCUnicodeString
	ProfilePath            mstypes.RPCUnicodeString
	HomeDirectory          mstypes.RPCUnicodeString
	HomeDirectoryDrive     mstypes.RPCUnicodeString
	LogonCount             uint16
	BadPasswordCount       uint16
	UserID                 uint32
	PrimaryGroupID         uint32
	GroupCount             uint32
	GroupIDs               []mstypes.GroupMembership `ndr:"pointer,conformant"`
	UserFlags              uint32
	UserSessionKey         mstypes.UserSessionKey
	LogonServer            mstypes.RPCUnicodeString
	LogonDomainName        mstypes.RPCUnicodeString
	LogonDomainID          mstypes.RPCSID `ndr:"pointer"`
	Reserved1              [2]uint32
	UserAccountControl     uint32
	SubAuthStatus          uint32
	LastSuccessfulILogon   mstypes.FileTime
	LastFailedILogon       mstypes.FileTime
	FailedILogonCount      uint32
	Reserved3              uint32
	SIDCount               uint32
	ExtraSIDs              []mstypes.KerbSidAndAttributes `ndr:"pointer,conformant"`
	ResourceGroupDomainSID mstypes.RPCSID                 `ndr:"pointer"`
	ResourceGroupCount     uint32
	ResourceGroupIDs       []mstypes.GroupMembership `ndr:"pointer,conformant"`
}

// Unmarshal bytes into the DeviceInfo struct.
//
// ASVS v5.0.0-1.5.2 (L2 / FULL): the data is only decoded to this fixed type.
// MS-PAC §2.5 (MUST / NONE): the lists have the length that NDR gives them, which is not compared with GroupCount,
// SidCount and ResourceGroupCount.
func (k *KerbValidationInfo) Unmarshal(b []byte) (err error) {
	dec := ndr.NewDecoder(bytes.NewReader(b))

	err = dec.Decode(k)
	if err != nil {
		err = fmt.Errorf("error unmarshalling KerbValidationInfo: %w", err)
	}

	return
}

// GetGroupMembershipSIDs returns a slice of strings containing the group membership SIDs found in the PAC.
//
// ASVS v5.0.0-8.4.1 (L2 / FULL): a group is named with the SID of its domain, so those of two domains aren't mistaken
// for each other.
func (k *KerbValidationInfo) GetGroupMembershipSIDs() []string {
	var g []string

	// MS-PAC §2.2.2 (INFO / NONE): the attributes are ignored, so a group which is not enabled is returned too.
	// MS-PAC §2.5 (INFO / PARTIAL): the SIDs of the groups are made from the domain and the RID, but the SIDs of the
	// user and the primary group are not.
	lSID := k.LogonDomainID.String()
	for i := range k.GroupIDs {
		g = append(g, fmt.Sprintf("%s-%d", lSID, k.GroupIDs[i].RelativeID))
	}

	// MS-PAC §2.2.1 (INFO / NONE): the attributes are ignored, so a group which is not enabled is returned too.
	// MS-PAC §2.2.1 (MUST / FULL): the undefined bits of the attributes are ignored.
	// MS-PAC §2.5 (MUST / NONE): the extra SIDs are used without a check that the D flag is set.
	// MS-PAC §4.1.2.2 (INFO / NONE): the SIDs are not filtered, such as those that only have a meaning on one machine.
	for _, s := range k.ExtraSIDs {
		var exists = false

		// ASVS v5.0.0-15.2.2 (L2 / PARTIAL): only the size of the ticket limits the number of groups. Each is compared
		// with all others, so the time grows with its square.
		for _, es := range g {
			if es == s.SID.String() {
				exists = true
				break
			}
		}

		if !exists {
			g = append(g, s.SID.String())
		}
	}

	// MS-PAC §2.5 (MUST / NONE): the resource groups are used without a check that the H flag is set.
	for _, r := range k.ResourceGroupIDs {
		var exists = false

		s := fmt.Sprintf("%s-%d", k.ResourceGroupDomainSID.String(), r.RelativeID)
		if slices.Contains(g, s) {
			exists = true
		}

		if !exists {
			g = append(g, s)
		}
	}

	return g
}
