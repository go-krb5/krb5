// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package pac_test

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/x/rpc/mstypes"

	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/pac"
	"github.com/go-krb5/krb5/types"
)

// TestSambaNTLMSupplementalCredential asserts MS-PAC Section 2.6.4, which has the L and N flags in the two least
// significant bits and both hashes always present, to be ignored when their flag is not set:
// https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/39f588d6-21e3-4e09-a9f2-d8f7b9b998bf
func TestSambaNTLMSupplementalCredential(t *testing.T) {
	t.Parallel()

	for _, c := range loadSambaPAC(t).NTLMCredentials {
		t.Run(c.Name, func(t *testing.T) {
			t.Parallel()

			var cred pac.NTLMSupplementalCred

			require.NoError(t, cred.Unmarshal(c.Credential))
			assert.Equal(t, uint32(0), cred.Version)
			assert.Equal(t, c.Flags, cred.Flags)

			assert.Equal(t, []byte(c.LM), cred.LMPassword)
			assert.Equal(t, []byte(c.NT), cred.NTPassword)
		})
	}
}

func TestNTLMSupplementalCredentialShouldSkipTheHashItsFlagsLeaveOut(t *testing.T) {
	t.Parallel()

	for _, c := range loadSambaPAC(t).NTLMCredentials {
		if c.Flags != ntlmHasNTHash {
			continue
		}

		for flags, expected := range map[uint32][]byte{ntlmHasNTHash: c.NT, ntlmHasNTHash << 24: nil} {
			b := append([]byte{}, c.Credential...)
			binary.LittleEndian.PutUint32(b[4:], flags)

			var cred pac.NTLMSupplementalCred

			require.NoError(t, cred.Unmarshal(b))

			assert.Equal(t, expected, cred.NTPassword)
			assert.Nil(t, cred.LMPassword)
		}
	}
}

func TestNTLMSupplementalCredentialShouldNotKeepHashesAfterAnError(t *testing.T) {
	t.Parallel()

	for _, c := range loadSambaPAC(t).NTLMCredentials {
		var cred pac.NTLMSupplementalCred

		require.NoError(t, cred.Unmarshal(c.Credential))
		require.Error(t, cred.Unmarshal(c.Credential[:len(c.Credential)-1]))
		assert.Nil(t, cred.LMPassword)
		assert.Nil(t, cred.NTPassword)
	}
}

func TestSambaCredentialsInfo(t *testing.T) {
	t.Parallel()

	key := types.EncryptionKey{KeyType: etypeID.AES256_CTS_HMAC_SHA1_96, KeyValue: make([]byte, 32)}

	for _, c := range loadSambaPAC(t).NTLMCredentials {
		t.Run(c.Name, func(t *testing.T) {
			t.Parallel()

			ed, err := crypto.GetEncryptedData(c.CredentialData, key, keyusage.KERB_NON_KERB_SALT, 0)
			require.NoError(t, err)

			b := binary.LittleEndian.AppendUint32(make([]byte, 4), uint32(key.KeyType)) //nolint:gosec

			var info pac.CredentialsInfo

			require.NoError(t, info.Unmarshal(append(b, ed.Cipher...), key))
			assert.Equal(t, uint32(1), info.PACCredentialData.CredentialCount)
			require.Len(t, info.PACCredentialData.Credentials, 1)
			assert.Equal(t, "NTLM", info.PACCredentialData.Credentials[0].PackageName.Value)
			assert.Equal(t, []byte(c.Credential), info.PACCredentialData.Credentials[0].Credentials)
		})
	}
}

func TestSambaS4UDelegationInfo(t *testing.T) {
	t.Parallel()

	for _, d := range loadSambaPAC(t).Delegations {
		var info pac.S4UDelegationInfo

		require.NoError(t, info.Unmarshal(d.Buffer))
		assert.Equal(t, d.Target, info.S4U2proxyTarget.Value)
		assert.Equal(t, len(d.Transited), int(info.TransitedListSize))
		require.Len(t, info.S4UTransitedServices, len(d.Transited))

		for i, s := range d.Transited {
			assert.Equal(t, s, info.S4UTransitedServices[i].Value)
		}
	}
}

func TestSambaDeviceInfo(t *testing.T) {
	t.Parallel()

	d := loadSambaPAC(t).Device

	var info pac.DeviceInfo

	require.NoError(t, info.Unmarshal(d.Buffer))
	assert.Equal(t, d.RID, info.UserID)
	assert.Equal(t, d.PrimaryGroup, info.PrimaryGroupID)
	assert.Equal(t, d.Domain, info.AccountDomainID.String())
	assert.Equal(t, d.Groups, relativeIDs(info.AccountGroupIDs))
	assert.Equal(t, uint32(1), info.SIDCount)
	require.Len(t, info.ExtraSIDs, len(d.ExtraSIDs))
	assert.Equal(t, d.ExtraSIDs[0], info.ExtraSIDs[0].SID.String())
	require.Len(t, info.DomainGroup, 1)
	assert.Equal(t, d.ResourceDomain, info.DomainGroup[0].DomainID.String())
	assert.Equal(t, d.ResourceGroups, relativeIDs(info.DomainGroup[0].GroupIDs))
}

func TestSambaDeviceClaimsInfo(t *testing.T) {
	t.Parallel()

	for _, c := range loadSambaPAC(t).DeviceClaims {
		t.Run(c.Name, func(t *testing.T) {
			t.Parallel()

			var info pac.DeviceClaimsInfo

			require.NoError(t, info.Unmarshal(c.Buffer))
			require.Len(t, info.ClaimsSet.ClaimsArrays, 1)

			entries := info.ClaimsSet.ClaimsArrays[0].ClaimEntries
			require.Len(t, entries, len(c.Claims))

			for i, expected := range c.Claims {
				assert.Equal(t, expected.ID, entries[i].ID)
				assert.Equal(t, expected.Type, entries[i].Type)

				var got any

				switch entries[i].Type {
				case mstypes.ClaimTypeIDInt64:
					got = entries[i].TypeInt64.Value
				case mstypes.ClaimTypeIDUInt64:
					got = entries[i].TypeUInt64.Value
				case mstypes.ClaimsTypeIDBoolean:
					got = entries[i].TypeBool.Value
				case mstypes.ClaimTypeIDString:
					values := make([]string, 0, len(entries[i].TypeString.Value))
					for _, v := range entries[i].TypeString.Value {
						values = append(values, v.Value)
					}

					got = values
				}

				b, err := json.Marshal(got)
				require.NoError(t, err)
				assert.Equal(t, exactJSON(t, expected.Values), exactJSON(t, b))
			}
		})
	}
}

func TestSambaUPNDNSInfo(t *testing.T) {
	t.Parallel()

	for _, u := range loadSambaPAC(t).UPN {
		t.Run(u.Name, func(t *testing.T) {
			t.Parallel()

			var info pac.UPNDNSInfo

			require.NoError(t, info.Unmarshal(u.Buffer))
			assert.Equal(t, u.Flags, info.Flags)
			assert.Equal(t, u.UPN, info.UPN)
			assert.Equal(t, u.DNSDomain, info.DNSDomain)
		})
	}
}

// exactJSON decodes numbers as they are written, where a float64 can't hold every integer of 64 bits.
func exactJSON(t *testing.T, b []byte) (v any) {
	t.Helper()

	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	require.NoError(t, dec.Decode(&v))

	return v
}

func relativeIDs(groups []mstypes.GroupMembership) (ids []uint32) {
	for _, g := range groups {
		ids = append(ids, g.RelativeID)
	}

	return ids
}

type sambaHex []byte

func (h *sambaHex) UnmarshalText(b []byte) (err error) {
	*h, err = hex.DecodeString(string(b))

	return err
}

type sambaPAC struct {
	NTLMCredentials []struct {
		Name           string   `json:"name"`
		Credential     sambaHex `json:"credential"`
		CredentialData sambaHex `json:"credential_data"`
		Flags          uint32   `json:"flags"`
		LM             sambaHex `json:"lm"`
		NT             sambaHex `json:"nt"`
	} `json:"ntlm_credentials"`
	Delegations []struct {
		Target    string   `json:"target"`
		Transited []string `json:"transited"`
		Buffer    sambaHex `json:"buffer"`
	} `json:"delegations"`
	Device struct {
		Buffer         sambaHex `json:"buffer"`
		RID            uint32   `json:"rid"`
		PrimaryGroup   uint32   `json:"primary_group"`
		Domain         string   `json:"domain"`
		Groups         []uint32 `json:"groups"`
		ExtraSIDs      []string `json:"extra_sids"`
		ResourceDomain string   `json:"resource_domain"`
		ResourceGroups []uint32 `json:"resource_groups"`
	} `json:"device"`
	DeviceClaims []struct {
		Name   string   `json:"name"`
		Buffer sambaHex `json:"buffer"`
		Claims []struct {
			ID     string          `json:"id"`
			Type   uint16          `json:"type"`
			Values json.RawMessage `json:"values"`
		} `json:"claims"`
	} `json:"device_claims"`
	UPN []struct {
		Name      string   `json:"name"`
		Buffer    sambaHex `json:"buffer"`
		Flags     uint32   `json:"flags"`
		UPN       string   `json:"upn"`
		DNSDomain string   `json:"dns_domain"`
	} `json:"upn_dns"`
}

func loadSambaPAC(t *testing.T) (f sambaPAC) {
	t.Helper()

	b, err := os.ReadFile("../test/testdata/samba/pac.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(b, &f))
	require.NotEmpty(t, f.NTLMCredentials)
	require.NotEmpty(t, f.Delegations)
	require.NotEmpty(t, f.DeviceClaims)
	require.NotEmpty(t, f.UPN)

	return f
}
