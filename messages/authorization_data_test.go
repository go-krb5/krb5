// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package messages

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/asn1tools"
	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/iana/adtype"
	"github.com/go-krb5/krb5/iana/asn1apptag"
	"github.com/go-krb5/krb5/iana/errorcode"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/keytab"
	"github.com/go-krb5/krb5/types"
)

func TestAPReqVerifyShouldCheckAuthorizationData(t *testing.T) {
	testCases := []struct {
		name     string
		have     int32
		expected string
	}{
		// RFC 4120 Section 5.2.6.1.
		{name: "IfRelevant", have: adtype.ADIfRelevant},
		// RFC 4120 Section 5.2.6.2.
		{name: "KDCIssued", have: adtype.ADKDCIssued},
		// RFC 4120 Section 5.2.6.3.
		{name: "AndOr", have: adtype.ADAndOr, expected: "5"},
		// RFC 4120 Section 5.2.6.4.
		{name: "MandatoryForKDC", have: adtype.ADMandatoryForKDC},
		// RFC 4556 Section 3.2.3.
		{name: "InitialVerifiedCAs", have: 9, expected: "9"},
		// RFC 6113 Section 5.5.
		{name: "AuthenticationStrength", have: adtype.ADAuthenticationStrength},
		// RFC 6113 Section 5.4.1.1.
		{name: "FastArmor", have: adtype.ADFXFastArmor, expected: "71"},
		// RFC 7751 Section 5.
		{name: "CAMMAC", have: adtype.ADCAMMAC},
		// RFC 8129 Section 3.
		{name: "AuthenticationIndicator", have: adtype.ADAuthenticationIndicator},
		{name: "APOptions", have: adtype.ADAuthDataAPOptions},
		{name: "PACOnItsOwn", have: adtype.ADWin2KPAC, expected: "128"},
		// RFC 4120 Section 5.2.6: "All negative values are reserved for local use".
		{name: "Local", have: -1, expected: "-1"},
	}

	for _, tc := range testCases {
		for _, place := range []string{"Ticket", "Authenticator"} {
			t.Run(tc.name+place, func(t *testing.T) {
				t.Parallel()

				ad := types.AuthorizationData{
					{ADType: adtype.ADIfRelevant, ADData: []byte{0x30, 0x00}},
					{ADType: tc.have, ADData: []byte{0x30, 0x00}},
				}

				var tkt, auth types.AuthorizationData
				if place == "Ticket" {
					tkt = ad
				} else {
					auth = ad
				}

				a, kt := authorizationDataAPReq(t, tkt, auth)

				ok, err := a.Verify(kt, time.Minute, types.HostAddress{}, nil, AcceptUnknownAuthorizationData())
				require.NoError(t, err)
				assert.True(t, ok)

				ok, err = a.Verify(kt, time.Minute, types.HostAddress{}, nil)

				if tc.expected == "" {
					require.NoError(t, err)
					assert.True(t, ok)

					return
				}

				var krberr KRBError

				require.ErrorAs(t, err, &krberr)
				assert.Equal(t, errorcode.KRB_ERR_GENERIC, krberr.ErrorCode)
				assert.Equal(t, "authorization data of type "+tc.expected+" is not supported and not marked as optional", krberr.EText)
				assert.False(t, ok)
			})
		}
	}
}

func TestVerifyAuthorizationDataShouldRefuseATicketThatIsNotDecrypted(t *testing.T) {
	assert.EqualError(t, (&Ticket{}).VerifyAuthorizationData(), "the ticket has not been decrypted, so its authorization data is not known")
}

func authorizationDataAPReq(t *testing.T, ticket, authenticator types.AuthorizationData) (APReq, *keytab.Keytab) {
	t.Helper()

	const realm = "TEST.GOKRB5"

	kt := keytab.New()
	require.NoError(t, kt.AddEntry("HTTP/host.test.gokrb5", realm, "password", time.Now(), 1, etypeID.AES256_CTS_HMAC_SHA1_96))

	cname := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "testuser1")
	sname := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "HTTP/host.test.gokrb5")
	now := time.Now().UTC()

	tkt, key, err := NewTicket(cname, realm, sname, realm, types.NewKrbFlags(), kt, etypeID.AES256_CTS_HMAC_SHA1_96, 1,
		now, now, now.Add(time.Hour), now.Add(time.Hour))
	require.NoError(t, err)

	require.NoError(t, tkt.DecryptEncPart(kt, nil))
	tkt.DecryptedEncPart.AuthorizationData = ticket

	b, err := asn1.Marshal(tkt.DecryptedEncPart, asn1.WithMarshalSlicePreserveTypes(true), asn1.WithMarshalSliceAllowStrings(true))
	require.NoError(t, err)

	tkt.EncPart, err = crypto.GetEncryptedData(asn1tools.AddASNAppTag(b, asn1apptag.EncTicketPart), kt.Entries[0].Key, keyusage.KDC_REP_TICKET, 1)
	require.NoError(t, err)

	auth, err := types.NewAuthenticator(realm, cname)
	require.NoError(t, err)

	auth.AuthorizationData = authenticator

	a, err := NewAPReq(tkt, key, auth)
	require.NoError(t, err)

	return a, kt
}
