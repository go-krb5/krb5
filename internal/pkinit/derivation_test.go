// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package pkinit

import (
	"encoding/asn1"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/types"
)

// RFC 4556 Appendix B.
func TestOctetStringToKey(t *testing.T) {
	t.Parallel()

	counted := make([]byte, 128)
	for i := range counted {
		counted[i] = byte(i % 17)
	}

	testCases := []struct {
		name     string
		have     []byte
		expected string
	}{
		{name: "Set1", have: make([]byte, 256), expected: "5ee50d675c809fe59e4a7762c54b65837547eafb159bd8cdc75ffca5911e4c41"},
		{name: "Set2", have: make([]byte, 128), expected: "acf7707c08973ddfdb27cd361442ccfba355c8884cb472f37da636d07d56787e"},
		{name: "Set3", have: counted, expected: "c442da585fcb80e43b47946f254093e37329d99001380db78371db3acf5c797e"},
		{name: "Set4", have: counted[:77], expected: "0053953b84c896f4eb385c3f2e751c4a590ed6ffadca6ff64f47ebeb8d780ffc"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			actual, err := octetStringToKey(tc.have, etypeID.AES256_CTS_HMAC_SHA1_96)
			require.NoError(t, err)
			assert.Equal(t, tc.expected, hex.EncodeToString(actual.KeyValue))
		})
	}
}

// RFC 8636 Section 8. Nothing uses the one with SHA-1. That for SHA-384 is from its erratum 8643.
func TestKeyDerivationFunctions(t *testing.T) {
	crypto.RegisterDeprecatedDes3CbcSha1Kd()
	t.Cleanup(func() { crypto.DeleteEType(etypeID.DES3_CBC_SHA1_KD) })

	testCases := []struct {
		name     string
		have     kdf
		etype    int32
		expected string
	}{
		{name: "SHA256", have: kdfs[0], etype: etypeID.AES256_CTS_HMAC_SHA1_96, expected: "77ef4e48c420ae3fec75109d7981697eed5d295c90c62564f7bfd101fa9bc1d5"},
		{name: "SHA384", have: kdfs[1], etype: etypeID.AES256_CTS_HMAC_SHA1_96, expected: "2da9824ca429ccdaeb553a09727346730a0a6c6a89a01b3c2e4987fc70800da2"},
		{name: "SHA512", have: kdfs[2], etype: etypeID.DES3_CBC_SHA1_KD, expected: "d3c78a79d65213efe9a826f75dfb01f72362fb16fb01dad6"},
	}

	e := exchange{
		client:  krb5PrincipalName{Realm: "SU.SE", Name: types.PrincipalName{NameType: nametype.KRB_NT_PRINCIPAL, NameString: []string{"lha"}}},
		server:  krb5PrincipalName{Realm: "SU.SE", Name: types.PrincipalName{NameType: nametype.KRB_NT_PRINCIPAL, NameString: []string{"krbtgt", "SU.SE"}}},
		asReq:   []byte(strings.Repeat("\xaa", 10)),
		pkASRep: []byte(strings.Repeat("\xbb", 9)),
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := tc.have.key(make([]byte, 256), tc.etype, e)
			require.NoError(t, err)
			assert.Equal(t, tc.expected, hex.EncodeToString(actual.KeyValue))
		})
	}
}

// RFC 4556 Section 3.2.2 and RFC 5349 Section 4.
func TestSelectGroup(t *testing.T) {
	t.Parallel()

	offer := func(groups ...Group) []byte {
		params := make([]asn1.RawValue, 0, len(groups))

		for _, g := range groups {
			key, err := g.generate()
			require.NoError(t, err)

			id, err := key.algorithm()
			require.NoError(t, err)

			b, err := asn1.Marshal(id)
			require.NoError(t, err)

			params = append(params, asn1.RawValue{FullBytes: b})
		}

		b, err := asn1.Marshal(params)
		require.NoError(t, err)

		return b
	}

	every := []Group{MODP1024, MODP2048, MODP4096, P256, P384, P521}

	testCases := []struct {
		name     string
		have     []byte
		accepted []Group
		expected Group
	}{
		{name: "MODP1024", have: offer(MODP1024), accepted: every, expected: MODP1024},
		{name: "MODP2048", have: offer(MODP2048), accepted: every, expected: MODP2048},
		{name: "MODP4096", have: offer(MODP4096), accepted: every, expected: MODP4096},
		{name: "P256", have: offer(P256), accepted: every, expected: P256},
		{name: "P384", have: offer(P384), accepted: every, expected: P384},
		{name: "P521", have: offer(P521), accepted: every, expected: P521},
		{name: "TheKDCHasThePreference", have: offer(P521, MODP2048), accepted: every, expected: P521},
		{name: "OnlyAnAcceptedOne", have: offer(MODP1024, P384), accepted: []Group{MODP2048, P384}, expected: P384},
		{name: "NoneIsAccepted", have: offer(MODP1024), accepted: []Group{MODP2048}},
		{name: "Malformed", have: []byte{0x30, 1}, accepted: every},
		{name: "Nothing", accepted: every},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			actual, ok := SelectGroup(tc.have, tc.accepted)
			assert.Equal(t, tc.expected, actual)
			assert.Equal(t, tc.expected != 0, ok)
		})
	}
}

func TestAnUnknownGroupIsAnError(t *testing.T) {
	t.Parallel()

	_, _, err := NewRequest(nil, 99, nil, 1, nil, false)
	assert.ErrorContains(t, err, "no key exchange group 99")
}
