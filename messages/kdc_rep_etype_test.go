// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package messages

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/asn1tools"
	"github.com/go-krb5/krb5/credentials"
	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/iana/patype"
	"github.com/go-krb5/krb5/types"
)

// RFC 4120 Section 5.2.9: the etype of the encrypted part says which algorithm it is encrypted with.
func TestASRepShouldRefuseAKeyOfAnotherEncryptionType(t *testing.T) {
	cname := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "testuser")

	hint, err := asn1tools.Marshal(types.ETypeInfo2{{EType: etypeID.AES128_CTS_HMAC_SHA1_96, Salt: "salt"}})
	require.NoError(t, err)

	pas := types.PADataSequence{{PADataType: patype.PA_ETYPE_INFO2, PADataValue: hint}}

	key, _, err := crypto.GetKeyFromPassword("password", cname, "TEST.GOKRB5", etypeID.AES128_CTS_HMAC_SHA1_96, pas)
	require.NoError(t, err)

	enc, err := crypto.GetEncryptedData([]byte("body"), key, keyusage.AS_REP_ENCPART, 1)
	require.NoError(t, err)

	enc.EType = etypeID.AES256_CTS_HMAC_SHA1_96

	rep := ASRep{KDCRepFields: KDCRepFields{CName: cname, CRealm: "TEST.GOKRB5", PAData: pas, EncPart: enc}}

	_, err = rep.DecryptEncPart(credentials.New("testuser", "TEST.GOKRB5").WithPassword("password"))
	assert.ErrorContains(t, err, "the reply is encrypted with encryption type 18, but the KDC only gave what is needed for a key of type 17")
}
