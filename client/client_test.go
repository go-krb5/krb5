// SPDX-FileCopyrightText: 2020 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/config"
	"github.com/go-krb5/krb5/credentials"
	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/iana/errorcode"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/iana/patype"
	"github.com/go-krb5/krb5/keytab"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
)

func TestAssumePreauthentication(t *testing.T) {
	t.Parallel()

	cl := NewWithKeytab("username", "REALM", &keytab.Keytab{}, &config.Config{}, AssumePreAuthentication(true))

	require.True(t, cl.settings.assumePreAuthentication.Load())
	require.True(t, cl.settings.AssumePreAuthentication())
}

func TestPreAuthETypeRejectsEmptyETypeInfo(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name  string
		patyp int32
		value any
	}{
		{"empty ETYPE-INFO2", patype.PA_ETYPE_INFO2, types.ETypeInfo2{}},
		{"empty ETYPE-INFO", patype.PA_ETYPE_INFO, types.ETypeInfo{}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			v, err := asn1.Marshal(tc.value,
				asn1.WithMarshalSlicePreserveTypes(true), asn1.WithMarshalSliceAllowStrings(true))
			require.NoError(t, err)

			pas, err := asn1.Marshal(types.PADataSequence{{PADataType: tc.patyp, PADataValue: v}},
				asn1.WithMarshalSlicePreserveTypes(true), asn1.WithMarshalSliceAllowStrings(true))
			require.NoError(t, err)

			krberr := messages.KRBError{EData: pas}

			require.NotPanics(t, func() {
				_, err := preAuthEType(&krberr)
				assert.Error(t, err)
			})
		})
	}
}

func TestPreAuthETypeSkipsUnsupportedEntries(t *testing.T) {
	t.Parallel()

	info := types.ETypeInfo2{
		{EType: etypeID.RC4_HMAC},
		{EType: etypeID.AES256_CTS_HMAC_SHA1_96, Salt: "TEST.GOKRB5testuser"},
	}

	v, err := asn1.Marshal(info, asn1.WithMarshalSlicePreserveTypes(true), asn1.WithMarshalSliceAllowStrings(true))
	require.NoError(t, err)

	pas, err := asn1.Marshal(types.PADataSequence{{PADataType: patype.PA_ETYPE_INFO2, PADataValue: v}},
		asn1.WithMarshalSlicePreserveTypes(true), asn1.WithMarshalSliceAllowStrings(true))
	require.NoError(t, err)

	krberr := messages.KRBError{EData: pas}

	et, err := preAuthEType(&krberr)

	require.NoError(t, err)
	assert.Equal(t, etypeID.AES256_CTS_HMAC_SHA1_96, et.GetETypeID())
}

func TestKeyShouldSaltWithTheClientsOwnPrincipalNotTheKRBErrors(t *testing.T) {
	t.Parallel()

	// RFC 4120 Section 3.1: a KRB-ERROR is not integrity protected, so the principal and realm it names are the
	// attacker's choice on any path where the error can be substituted. The default string-to-key salt must come
	// from the identity the client is authenticating as.
	pas, err := asn1.Marshal(types.PADataSequence{},
		asn1.WithMarshalSlicePreserveTypes(true), asn1.WithMarshalSliceAllowStrings(true))
	require.NoError(t, err)

	krberr := messages.KRBError{
		ErrorCode: errorcode.KDC_ERR_PREAUTH_REQUIRED,
		CName:     types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "attacker"),
		CRealm:    attackerRealm,
		EData:     pas,
	}

	cl := NewWithPassword("testuser", "TEST.GOKRB5", "passwordvalue", &config.Config{})

	et, err := crypto.GetEType(etypeID.AES256_CTS_HMAC_SHA1_96)
	require.NoError(t, err)

	key, _, err := cl.Key(et, 0, &krberr)
	require.NoError(t, err)

	expected, _, err := crypto.GetKeyFromPassword("passwordvalue", cl.Credentials.CName(), cl.Credentials.Domain(),
		etypeID.AES256_CTS_HMAC_SHA1_96, types.PADataSequence{})
	require.NoError(t, err)

	assert.Equal(t, expected.KeyValue, key.KeyValue)
}

func TestKeyShouldStillHonourTheExplicitSaltInTheKRBErrors(t *testing.T) {
	t.Parallel()

	// RFC 4120 Section 5.2.7.5: the salt in PA-ETYPE-INFO2 is what the KDC actually stretched the password with,
	// so it is honoured even though it too arrives unauthenticated. Only the default is taken from the client.
	info := types.ETypeInfo2{{EType: etypeID.AES256_CTS_HMAC_SHA1_96, Salt: "TEST.GOKRB5explicitsalt"}}

	v, err := asn1.Marshal(info, asn1.WithMarshalSlicePreserveTypes(true), asn1.WithMarshalSliceAllowStrings(true))
	require.NoError(t, err)

	pas, err := asn1.Marshal(types.PADataSequence{{PADataType: patype.PA_ETYPE_INFO2, PADataValue: v}},
		asn1.WithMarshalSlicePreserveTypes(true), asn1.WithMarshalSliceAllowStrings(true))
	require.NoError(t, err)

	krberr := messages.KRBError{
		ErrorCode: errorcode.KDC_ERR_PREAUTH_REQUIRED,
		CName:     types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "attacker"),
		CRealm:    attackerRealm,
		EData:     pas,
	}

	cl := NewWithPassword("testuser", "TEST.GOKRB5", "passwordvalue", &config.Config{})

	et, err := crypto.GetEType(etypeID.AES256_CTS_HMAC_SHA1_96)
	require.NoError(t, err)

	key, _, err := cl.Key(et, 0, &krberr)
	require.NoError(t, err)

	expected, err := et.StringToKey("passwordvalue", "TEST.GOKRB5explicitsalt", et.GetDefaultStringToKeyParams())
	require.NoError(t, err)

	assert.Equal(t, expected, key.KeyValue)
}

func TestKeyUsesTheSaltForTheRequestedEType(t *testing.T) {
	t.Parallel()

	cl := NewWithPassword("testuser", "TEST.GOKRB5", "passwordvalue", &config.Config{})

	krberr := preAuthRequired(t, types.ETypeInfo2{
		{EType: etypeID.AES256_CTS_HMAC_SHA1_96, Salt: aes256Salt},
		{EType: etypeID.AES128_CTS_HMAC_SHA1_96, Salt: "TEST.GOKRB5aes128salt"},
	})

	et, err := crypto.GetEType(etypeID.AES128_CTS_HMAC_SHA1_96)
	require.NoError(t, err)

	key, _, err := cl.Key(et, 0, &krberr)
	require.NoError(t, err)

	expected, err := et.StringToKey("passwordvalue", "TEST.GOKRB5aes128salt", et.GetDefaultStringToKeyParams())
	require.NoError(t, err)

	assert.Equal(t, etypeID.AES128_CTS_HMAC_SHA1_96, key.KeyType)
	assert.Equal(t, expected, key.KeyValue)
}

func TestKeyDoesNotApplyAnotherETypesKeptSalt(t *testing.T) {
	t.Parallel()

	cl := NewWithPassword("testuser", "TEST.GOKRB5", "passwordvalue", &config.Config{})
	cl.settings.preAuthPAData.store(cl.Credentials.CName(), cl.Credentials.Domain(),
		etypeInfo2PAData(t, types.ETypeInfo2{{EType: etypeID.AES256_CTS_HMAC_SHA1_96, Salt: aes256Salt}}))

	aes128, err := crypto.GetEType(etypeID.AES128_CTS_HMAC_SHA1_96)
	require.NoError(t, err)

	key, _, err := cl.Key(aes128, 0, nil)
	require.NoError(t, err)

	expected, _, err := crypto.GetKeyFromPassword("passwordvalue", cl.Credentials.CName(), cl.Credentials.Domain(),
		etypeID.AES128_CTS_HMAC_SHA1_96, types.PADataSequence{})
	require.NoError(t, err)

	assert.Equal(t, expected, key)
}

func TestKeyUsesTheKeptSalt(t *testing.T) {
	t.Parallel()

	cl := NewWithPassword("testuser", "TEST.GOKRB5", "passwordvalue", &config.Config{})
	cl.settings.preAuthPAData.store(cl.Credentials.CName(), cl.Credentials.Domain(),
		etypeInfo2PAData(t, types.ETypeInfo2{{EType: etypeID.AES256_CTS_HMAC_SHA1_96, Salt: keptSalt}}))

	et, err := crypto.GetEType(etypeID.AES256_CTS_HMAC_SHA1_96)
	require.NoError(t, err)

	key, _, err := cl.Key(et, 0, nil)
	require.NoError(t, err)

	expected, err := et.StringToKey("passwordvalue", keptSalt, et.GetDefaultStringToKeyParams())
	require.NoError(t, err)

	assert.Equal(t, expected, key.KeyValue)
}

func TestKeyDoesNotKeepTheSaltInAKRBError(t *testing.T) {
	t.Parallel()

	cl := NewWithPassword("testuser", "TEST.GOKRB5", "passwordvalue", &config.Config{})

	krberr := preAuthRequired(t, types.ETypeInfo2{{EType: etypeID.AES256_CTS_HMAC_SHA1_96, Salt: keptSalt}})

	et, err := crypto.GetEType(etypeID.AES256_CTS_HMAC_SHA1_96)
	require.NoError(t, err)

	_, _, err = cl.Key(et, 0, &krberr)
	require.NoError(t, err)

	key, _, err := cl.Key(et, 0, nil)
	require.NoError(t, err)

	expected, _, err := crypto.GetKeyFromPassword("passwordvalue", cl.Credentials.CName(), cl.Credentials.Domain(),
		etypeID.AES256_CTS_HMAC_SHA1_96, types.PADataSequence{})
	require.NoError(t, err)

	assert.Equal(t, expected, key)
}

func TestKeyForgetsTheKeptSaltWhenTheCredentialsChange(t *testing.T) {
	t.Parallel()

	cl := NewWithPassword("testuser", "TEST.GOKRB5", "passwordvalue", &config.Config{})
	cl.settings.preAuthPAData.store(cl.Credentials.CName(), cl.Credentials.Domain(),
		etypeInfo2PAData(t, types.ETypeInfo2{{EType: etypeID.AES256_CTS_HMAC_SHA1_96, Salt: keptSalt}}))

	cl.Credentials = credentials.New("otheruser", "TEST.GOKRB5").WithPassword("passwordvalue")

	et, err := crypto.GetEType(etypeID.AES256_CTS_HMAC_SHA1_96)
	require.NoError(t, err)

	key, _, err := cl.Key(et, 0, nil)
	require.NoError(t, err)

	expected, _, err := crypto.GetKeyFromPassword("passwordvalue", cl.Credentials.CName(), cl.Credentials.Domain(),
		etypeID.AES256_CTS_HMAC_SHA1_96, types.PADataSequence{})
	require.NoError(t, err)

	assert.Equal(t, expected, key)
}

func TestKeyIsSafeForConcurrentUse(t *testing.T) {
	t.Parallel()

	cl := NewWithPassword("testuser", "TEST.GOKRB5", "passwordvalue", &config.Config{})

	et, err := crypto.GetEType(etypeID.AES256_CTS_HMAC_SHA1_96)
	require.NoError(t, err)

	var wg sync.WaitGroup

	for i := range 8 {
		salt := fmt.Sprintf("TEST.GOKRB5salt%d", i)
		krberr := preAuthRequired(t, types.ETypeInfo2{{EType: etypeID.AES256_CTS_HMAC_SHA1_96, Salt: salt}})

		expected, err := et.StringToKey("passwordvalue", salt, et.GetDefaultStringToKeyParams())
		require.NoError(t, err)

		wg.Add(2)

		go func() {
			defer wg.Done()

			key, _, err := cl.Key(et, 0, &krberr)
			assert.NoError(t, err)
			assert.Equal(t, expected, key.KeyValue, "a key was derived with a salt from another call")
		}()

		go func() {
			defer wg.Done()

			cl.settings.preAuthPAData.store(cl.Credentials.CName(), cl.Credentials.Domain(), etypeInfo2PAData(t,
				types.ETypeInfo2{{EType: etypeID.AES256_CTS_HMAC_SHA1_96, Salt: salt}}))

			_, _, err := cl.Key(et, 0, nil)
			assert.NoError(t, err)
		}()
	}

	wg.Wait()
}

func preAuthRequired(t *testing.T, info types.ETypeInfo2) messages.KRBError {
	t.Helper()

	pas, err := asn1.Marshal(etypeInfo2PAData(t, info), asn1.WithMarshalSlicePreserveTypes(true), asn1.WithMarshalSliceAllowStrings(true))
	require.NoError(t, err)

	return messages.KRBError{ErrorCode: errorcode.KDC_ERR_PREAUTH_REQUIRED, EData: pas}
}

func etypeInfo2PAData(t *testing.T, info types.ETypeInfo2) types.PADataSequence {
	t.Helper()

	v, err := asn1.Marshal(info, asn1.WithMarshalSlicePreserveTypes(true), asn1.WithMarshalSliceAllowStrings(true))
	require.NoError(t, err)

	return types.PADataSequence{{PADataType: patype.PA_ETYPE_INFO2, PADataValue: v}}
}

const (
	attackerRealm = "EVIL.GOKRB5"
	aes256Salt    = "TEST.GOKRB5aes256salt"
	keptSalt      = "TEST.GOKRB5keptsalt"
)

func TestNewClientShouldUseTheDefaultRealmWhenTheRealmIsEmpty(t *testing.T) {
	cfg, err := config.NewFromString("[libdefaults]\n default_realm = TEST.GOKRB5\n[realms]\n TEST.GOKRB5 = {\n  kdc = 127.0.0.1:88\n }\n OTHER.GOKRB5 = {\n  kdc = 127.0.0.1:88\n }\n")
	require.NoError(t, err)

	kt := keytab.New()
	require.NoError(t, kt.AddEntry("username", "TEST.GOKRB5", "password", time.Now(), 1, etypeID.AES256_CTS_HMAC_SHA1_96))

	clients := map[string]*Client{
		"Password": NewWithPassword("username", "", "password", cfg),
		"Keytab":   NewWithKeytab("username", "", kt, cfg),
	}

	for name, cl := range clients {
		t.Run(name, func(t *testing.T) {
			ok, err := cl.IsConfigured()
			require.NoError(t, err)
			assert.True(t, ok)
			assert.Equal(t, "TEST.GOKRB5", cl.Credentials.Realm())
		})
	}

	t.Run("ShouldKeepAnExplicitRealm", func(t *testing.T) {
		cl := NewWithPassword("username", "OTHER.GOKRB5", "password", cfg)
		assert.Equal(t, "OTHER.GOKRB5", cl.Credentials.Realm())
	})
}
