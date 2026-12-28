// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package types

import (
	"encoding/hex"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/iana"
	"github.com/go-krb5/krb5/iana/adtype"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/internal/fixture"
)

func TestUnmarshalAuthenticator(t *testing.T) {
	t.Parallel()
	a := unmarshalAuthenticatorTest(t, fixture.ASN1(t, "authenticator"))
	tt, _ := time.Parse(testTimeFormat, testTime)

	assert.Equal(t, iana.PVNO, a.AVNO)
	assert.Equal(t, athenaRealm, a.CRealm)
	assert.Equal(t, nametype.KRB_NT_PRINCIPAL, a.CName.NameType)
	assert.Equal(t, len(testPrincipalName), len(a.CName.NameString))
	assert.Equal(t, testPrincipalName, a.CName.NameString)
	assert.Equal(t, int32(1), a.Cksum.CksumType)
	assert.Equal(t, []byte("1234"), a.Cksum.Checksum)
	assert.Equal(t, 123456, a.Cusec)
	assert.Equal(t, tt, a.CTime)
	assert.Equal(t, int32(1), a.SubKey.KeyType)
	assert.Equal(t, []byte("12345678"), a.SubKey.KeyValue)
	assert.Equal(t, 2, len(a.AuthorizationData))

	for _, entry := range a.AuthorizationData {
		assert.Equal(t, adtype.ADIfRelevant, entry.ADType)
		assert.Equal(t, []byte(testAuthorizationDataValue), entry.ADData)
	}
}

func TestUnmarshalAuthenticatorWithoutOptionals(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name string
		have string
	}{
		{name: "Empty", have: fixture.ASN1(t, "authenticator(optionals empty)")},
		{name: "NULL", have: fixture.ASN1(t, "authenticator(optionals NULL)")},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			a := unmarshalAuthenticatorTest(t, tc.have)
			tt, _ := time.Parse(testTimeFormat, testTime)

			assert.Equal(t, iana.PVNO, a.AVNO)
			assert.Equal(t, athenaRealm, a.CRealm)
			assert.Equal(t, nametype.KRB_NT_PRINCIPAL, a.CName.NameType)
			assert.Equal(t, len(testPrincipalName), len(a.CName.NameString))
			assert.Equal(t, testPrincipalName, a.CName.NameString)
			assert.Equal(t, 123456, a.Cusec)
			assert.Equal(t, tt, a.CTime)
		})
	}
}

func TestMarshalAuthenticator(t *testing.T) {
	t.Parallel()

	var a Authenticator

	b, err := hex.DecodeString(fixture.ASN1(t, "authenticator"))
	require.NoError(t, err)

	require.NoError(t, a.Unmarshal(b))

	mb, err := a.Marshal()
	require.NoError(t, err)

	assert.Equal(t, b, mb)
}

func unmarshalAuthenticatorTest(t *testing.T, v string) Authenticator {
	var a Authenticator

	b, err := hex.DecodeString(v)
	require.NoError(t, err)

	require.NoError(t, a.Unmarshal(b))

	return a
}
