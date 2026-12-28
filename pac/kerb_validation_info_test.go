// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package pac

import (
	"encoding/hex"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/x/rpc/mstypes"

	"github.com/go-krb5/krb5/internal/fixture"
)

func TestKerbValidationInfoUnmarshal(t *testing.T) {
	type extraSID struct {
		sid        string
		attributes uint32
	}

	testCases := []struct {
		name                                            string
		have                                            string
		expectedLogOnTime                               time.Time
		expectedLogOffTime                              time.Time
		expectedKickOffTime                             time.Time
		expectedPasswordLastSet                         time.Time
		expectedPasswordCanChange                       time.Time
		expectedEffectiveName                           string
		expectedFullName                                string
		expectedLogonScript                             string
		expectedLogonCount                              uint16
		expectedUserID                                  uint32
		expectedGroupCount                              uint32
		expectedGroupIDs                                []mstypes.GroupMembership
		expectedUserFlags                               uint32
		expectedLogonServer                             string
		expectedLogonDomainName                         string
		expectedLogonDomainID                           string
		expectedUserAccountControl                      uint32
		expectedSIDCount                                uint32
		expectedExtraSIDs                               []extraSID
		expectedResourceGroupDomainSIDSubAuthorityCount uint8
		expectedResourceGroupDomainSID                  string
		expectedResourceGroupIDs                        []mstypes.GroupMembership
		expectedGroupMembershipSIDs                     []string
	}{
		{
			name:                      "Microsoft",
			have:                      fixture.Read(t, "../test/fixtures/ms-pac/kerb_validation_info.hex"),
			expectedLogOnTime:         time.Date(2006, 4, 28, 1, 42, 50, 925640100, time.UTC),
			expectedLogOffTime:        time.Date(30828, 9, 14, 2, 48, 5, 477580700, time.UTC),
			expectedKickOffTime:       time.Date(30828, 9, 14, 2, 48, 5, 477580700, time.UTC),
			expectedPasswordLastSet:   time.Date(2006, 3, 18, 10, 44, 54, 837147900, time.UTC),
			expectedPasswordCanChange: time.Date(2006, 3, 19, 10, 44, 54, 837147900, time.UTC),
			expectedEffectiveName:     "lzhu",
			expectedFullName:          "Liqiang(Larry) Zhu",
			expectedLogonScript:       "ntds2.bat",
			expectedLogonCount:        4180,
			expectedUserID:            2914711,
			expectedGroupCount:        26,
			expectedGroupIDs: []mstypes.GroupMembership{
				{RelativeID: 3392609, Attributes: 7},
				{RelativeID: 2999049, Attributes: 7},
				{RelativeID: 3322974, Attributes: 7},
				{RelativeID: 513, Attributes: 7},
				{RelativeID: 2931095, Attributes: 7},
				{RelativeID: 3338539, Attributes: 7},
				{RelativeID: 3354830, Attributes: 7},
				{RelativeID: 3026599, Attributes: 7},
				{RelativeID: 3338538, Attributes: 7},
				{RelativeID: 2931096, Attributes: 7},
				{RelativeID: 3392610, Attributes: 7},
				{RelativeID: 3342740, Attributes: 7},
				{RelativeID: 3392630, Attributes: 7},
				{RelativeID: 3014318, Attributes: 7},
				{RelativeID: 2937394, Attributes: 7},
				{RelativeID: 3278870, Attributes: 7},
				{RelativeID: 3038018, Attributes: 7},
				{RelativeID: 3322975, Attributes: 7},
				{RelativeID: 3513546, Attributes: 7},
				{RelativeID: 2966661, Attributes: 7},
				{RelativeID: 3338434, Attributes: 7},
				{RelativeID: 3271401, Attributes: 7},
				{RelativeID: 3051245, Attributes: 7},
				{RelativeID: 3271606, Attributes: 7},
				{RelativeID: 3026603, Attributes: 7},
				{RelativeID: 3018354, Attributes: 7},
			},
			expectedUserFlags:          32,
			expectedLogonServer:        "NTDEV-DC-05",
			expectedLogonDomainName:    "NTDEV",
			expectedLogonDomainID:      "S-1-5-21-397955417-626881126-188441444",
			expectedUserAccountControl: 16,
			expectedSIDCount:           13,
			expectedExtraSIDs: []extraSID{
				{sid: "S-1-5-21-773533881-1816936887-355810188-513", attributes: 7},
				{sid: "S-1-5-21-397955417-626881126-188441444-3101812", attributes: 536870919},
				{sid: "S-1-5-21-397955417-626881126-188441444-3291368", attributes: 536870919},
				{sid: "S-1-5-21-397955417-626881126-188441444-3291341", attributes: 536870919},
				{sid: "S-1-5-21-397955417-626881126-188441444-3322973", attributes: 536870919},
				{sid: "S-1-5-21-397955417-626881126-188441444-3479105", attributes: 536870919},
				{sid: "S-1-5-21-397955417-626881126-188441444-3271400", attributes: 536870919},
				{sid: "S-1-5-21-397955417-626881126-188441444-3283393", attributes: 536870919},
				{sid: "S-1-5-21-397955417-626881126-188441444-3338537", attributes: 536870919},
				{sid: "S-1-5-21-397955417-626881126-188441444-3038991", attributes: 536870919},
				{sid: "S-1-5-21-397955417-626881126-188441444-3037999", attributes: 536870919},
				{sid: "S-1-5-21-397955417-626881126-188441444-3248111", attributes: 536870919},
			},
			expectedResourceGroupDomainSID: "S-1-0",
		},
		{
			name:                      "GOKRB5",
			have:                      fixture.Read(t, "../test/fixtures/active-directory/kerb_validation_info.hex"),
			expectedLogOnTime:         time.Date(2017, 5, 6, 15, 53, 11, 825766900, time.UTC),
			expectedLogOffTime:        time.Date(30828, 9, 14, 2, 48, 5, 477580700, time.UTC),
			expectedKickOffTime:       time.Date(30828, 9, 14, 2, 48, 5, 477580700, time.UTC),
			expectedPasswordLastSet:   time.Date(2017, 5, 6, 7, 23, 8, 968750000, time.UTC),
			expectedPasswordCanChange: time.Date(2017, 5, 7, 7, 23, 8, 968750000, time.UTC),
			expectedEffectiveName:     "testuser1",
			expectedFullName:          "Test1 User1",
			expectedLogonCount:        216,
			expectedUserID:            1105,
			expectedGroupCount:        5,
			expectedGroupIDs: []mstypes.GroupMembership{
				{RelativeID: 513, Attributes: 7},
				{RelativeID: 1108, Attributes: 7},
				{RelativeID: 1109, Attributes: 7},
				{RelativeID: 1115, Attributes: 7},
				{RelativeID: 1116, Attributes: 7},
			},
			expectedUserFlags:          32,
			expectedLogonServer:        "ADDC",
			expectedLogonDomainName:    "TEST",
			expectedLogonDomainID:      "S-1-5-21-3167651404-3865080224-2280184895",
			expectedUserAccountControl: 528,
			expectedSIDCount:           2,
			expectedExtraSIDs: []extraSID{
				{sid: "S-1-5-21-3167651404-3865080224-2280184895-1114", attributes: 536870919},
				{sid: "S-1-5-21-3167651404-3865080224-2280184895-1111", attributes: 536870919},
			},
			expectedResourceGroupDomainSID: "S-1-0",
		},
		{
			name:                      "DomainTrust",
			have:                      fixture.Read(t, "../test/fixtures/active-directory/kerb_validation_info_trust.hex"),
			expectedLogOnTime:         time.Date(2017, 10, 14, 12, 03, 41, 52409900, time.UTC),
			expectedLogOffTime:        time.Date(30828, 9, 14, 2, 48, 5, 477580700, time.UTC),
			expectedKickOffTime:       time.Date(30828, 9, 14, 2, 48, 5, 477580700, time.UTC),
			expectedPasswordLastSet:   time.Date(2017, 10, 10, 20, 42, 56, 220282300, time.UTC),
			expectedPasswordCanChange: time.Date(2017, 10, 11, 20, 42, 56, 220282300, time.UTC),
			expectedEffectiveName:     "testuser1",
			expectedFullName:          "Test1 User1",
			expectedLogonCount:        46,
			expectedUserID:            1106,
			expectedGroupCount:        3,
			expectedGroupIDs: []mstypes.GroupMembership{
				{RelativeID: 1110, Attributes: 7},
				{RelativeID: 513, Attributes: 7},
				{RelativeID: 1109, Attributes: 7},
			},
			expectedUserFlags:          544,
			expectedLogonServer:        "UDC",
			expectedLogonDomainName:    "USER",
			expectedLogonDomainID:      "S-1-5-21-2284869408-3503417140-1141177250",
			expectedUserAccountControl: 528,
			expectedSIDCount:           1,
			expectedExtraSIDs: []extraSID{
				{sid: "S-1-18-1", attributes: 7},
			},
			expectedResourceGroupDomainSIDSubAuthorityCount: 4,
			expectedResourceGroupDomainSID:                  "S-1-5-21-3062750306-1230139592-1973306805",
			expectedResourceGroupIDs: []mstypes.GroupMembership{
				{RelativeID: 1107, Attributes: 536870919},
				{RelativeID: 1108, Attributes: 536870919},
			},
			expectedGroupMembershipSIDs: []string{
				"S-1-5-21-2284869408-3503417140-1141177250-1110",
				"S-1-5-21-2284869408-3503417140-1141177250-513",
				"S-1-5-21-2284869408-3503417140-1141177250-1109",
				"S-1-18-1",
				"S-1-5-21-3062750306-1230139592-1973306805-1107",
				"S-1-5-21-3062750306-1230139592-1973306805-1108",
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			b, err := hex.DecodeString(tc.have)
			require.NoError(t, err)

			var k KerbValidationInfo

			require.NoError(t, k.Unmarshal(b))

			assert.Equal(t, tc.expectedLogOnTime, k.LogOnTime.Time())
			assert.Equal(t, tc.expectedLogOffTime, k.LogOffTime.Time())
			assert.Equal(t, tc.expectedKickOffTime, k.KickOffTime.Time())
			assert.Equal(t, tc.expectedPasswordLastSet, k.PasswordLastSet.Time())
			assert.Equal(t, tc.expectedPasswordCanChange, k.PasswordCanChange.Time())

			assert.Equal(t, tc.expectedEffectiveName, k.EffectiveName.String())
			assert.Equal(t, tc.expectedFullName, k.FullName.String())
			assert.Equal(t, tc.expectedLogonScript, k.LogonScript.String())
			assert.Equal(t, "", k.ProfilePath.String())
			assert.Equal(t, "", k.HomeDirectory.String())
			assert.Equal(t, "", k.HomeDirectoryDrive.String())

			assert.Equal(t, tc.expectedLogonCount, k.LogonCount)
			assert.Equal(t, uint16(0), k.BadPasswordCount)
			assert.Equal(t, tc.expectedUserID, k.UserID)
			assert.Equal(t, uint32(513), k.PrimaryGroupID)
			assert.Equal(t, tc.expectedGroupCount, k.GroupCount)
			assert.Equal(t, tc.expectedGroupIDs, k.GroupIDs)
			assert.Equal(t, tc.expectedUserFlags, k.UserFlags)
			assert.Equal(t, mstypes.UserSessionKey{CypherBlock: [2]mstypes.CypherBlock{{Data: [8]byte{}}, {Data: [8]byte{}}}}, k.UserSessionKey)

			assert.Equal(t, tc.expectedLogonServer, k.LogonServer.Value)
			assert.Equal(t, tc.expectedLogonDomainName, k.LogonDomainName.Value)
			assert.Equal(t, tc.expectedLogonDomainID, k.LogonDomainID.String())

			assert.Equal(t, tc.expectedUserAccountControl, k.UserAccountControl)
			assert.Equal(t, uint32(0), k.SubAuthStatus)
			assert.Equal(t, time.Date(1601, 1, 1, 0, 0, 0, 0, time.UTC), k.LastSuccessfulILogon.Time())
			assert.Equal(t, time.Date(1601, 1, 1, 0, 0, 0, 0, time.UTC), k.LastFailedILogon.Time())
			assert.Equal(t, uint32(0), k.FailedILogonCount)

			assert.Equal(t, tc.expectedSIDCount, k.SIDCount)
			assert.Equal(t, int(k.SIDCount), len(k.ExtraSIDs))

			for i, s := range tc.expectedExtraSIDs {
				assert.Equal(t, s.sid, k.ExtraSIDs[i].SID.String())
				assert.Equal(t, s.attributes, k.ExtraSIDs[i].Attributes)
			}

			assert.Equal(t, tc.expectedResourceGroupDomainSIDSubAuthorityCount, k.ResourceGroupDomainSID.SubAuthorityCount)
			assert.Equal(t, tc.expectedResourceGroupDomainSID, k.ResourceGroupDomainSID.String())
			assert.Equal(t, tc.expectedResourceGroupIDs, k.ResourceGroupIDs)

			if tc.expectedGroupMembershipSIDs != nil {
				assert.Equal(t, tc.expectedGroupMembershipSIDs, k.GetGroupMembershipSIDs())
			}
		})
	}
}
