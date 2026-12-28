// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package messages

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/config"
	"github.com/go-krb5/krb5/credentials"
	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/iana/chksumtype"
	"github.com/go-krb5/krb5/iana/errorcode"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/iana/patype"
	"github.com/go-krb5/krb5/keytab"
	"github.com/go-krb5/krb5/types"
)

func TestMITKDCMessagesShouldReencodeIdentically(t *testing.T) {
	forEachMITClient(t, func(t *testing.T, _ mitRealm, c mitClient) {
		for i, x := range c.Exchanges {
			for _, b := range [][]byte{x.Request, x.Reply} {
				m := mitKDCMessage(t, b)

				out, err := m.Marshal()
				require.NoError(t, err, "exchange %d", i)
				assert.Equal(t, hex.EncodeToString(b), hex.EncodeToString(out), "exchange %d: %T", i, m)
			}
		}
	})
}

func TestMITASRepShouldVerifyWithThePassword(t *testing.T) {
	forEachMITClient(t, func(t *testing.T, r mitRealm, c mitClient) {
		req, rep, ok := c.as(t)
		if !ok {
			t.Skip("no AS-REP was issued")
		}

		valid, err := rep.Verify(anyTime(), credentials.New(c.Requested, r.Realm).WithPassword(c.Password), req)
		require.NoError(t, err)
		assert.True(t, valid)

		assert.Equal(t, c.TGT.key(), rep.DecryptedEncPart.Key)
		assert.Equal(t, c.TGT.AuthTime, rep.DecryptedEncPart.AuthTime.Unix())
		assert.Equal(t, c.TGT.EndTime, rep.DecryptedEncPart.EndTime.Unix())
		assert.Equal(t, c.TGT.Client.Components, rep.CName.NameString)
		assert.Equal(t, c.TGT.Server.Components, rep.DecryptedEncPart.SName.NameString)
	})
}

func TestMITASRepShouldNotVerifyWithAnotherPassword(t *testing.T) {
	forEachMITClient(t, func(t *testing.T, r mitRealm, c mitClient) {
		req, rep, ok := c.as(t)
		if !ok {
			t.Skip("no AS-REP was issued")
		}

		valid, err := rep.Verify(anyTime(), credentials.New(c.Requested, r.Realm).WithPassword("not-it"), req)
		assert.Error(t, err)
		assert.False(t, valid)
	})
}

// TestASRepVerifyShouldRequireTheRequestChecksum asserts RFC 6806 Section 11: "A client MUST reject a response for
// which it sent PA-REQ-ENC-PA-REP if the ENC-PA-REP ticket flag is set and the PA-REQ-ENC-PA-REP padata item is absent
// or the checksum is not successfully verified": https://www.rfc-editor.org/rfc/rfc6806#section-11
func TestASRepVerifyShouldRequireTheRequestChecksum(t *testing.T) {
	forEachMITRealm(t, func(t *testing.T, r mitRealm) {
		for _, tc := range []struct {
			name   string
			change func(pas types.PADataSequence) types.PADataSequence
			ok     bool
		}{
			{"unchanged", func(pas types.PADataSequence) types.PADataSequence { return pas }, true},
			{"checksum altered", func(pas types.PADataSequence) types.PADataSequence {
				for i, pa := range pas {
					if pa.PADataType == patype.PA_REQ_ENC_PA_REP {
						pas[i].PADataValue[len(pa.PADataValue)-1] ^= 1
					}
				}

				return pas
			}, false},
			{"checksum absent", func(pas types.PADataSequence) types.PADataSequence {
				return append(withoutPAData(pas, patype.PA_REQ_ENC_PA_REP), types.PAData{PADataType: patype.PA_SUPPORTED_ETYPES, PADataValue: make([]byte, 4)})
			}, false},
			// PA-FX-FAST is only sent "if the KDC supports FAST", which Section 11 does not require of it.
			{"KDC without FAST", func(pas types.PADataSequence) types.PADataSequence {
				return withoutPAData(pas, patype.PA_FX_FAST)
			}, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				c := r.client(t, "preauth")
				req, rep, _ := c.as(t)
				creds := credentials.New(c.Requested, r.Realm).WithPassword(c.Password)

				key, err := rep.DecryptEncPart(creds)
				require.NoError(t, err)

				rep.DecryptedEncPart.EncPAData = tc.change(rep.DecryptedEncPart.EncPAData)

				b, err := rep.DecryptedEncPart.Marshal()
				require.NoError(t, err)

				rep.EncPart, err = crypto.GetEncryptedData(b, key, keyusage.AS_REP_ENCPART, rep.EncPart.KVNO)
				require.NoError(t, err)

				ok, err := rep.Verify(anyTime(), creds, req)
				assert.Equal(t, tc.ok, ok)

				if tc.ok {
					assert.NoError(t, err)
				} else {
					assert.Error(t, err)
				}
			})
		}
	})
}

func TestMITPAEncTimestampShouldDecryptWithThePassword(t *testing.T) {
	forEachMITRealm(t, func(t *testing.T, r mitRealm) {
		for _, name := range []string{"preauth", "onlyrealm", "special", "canonical"} {
			t.Run(name, func(t *testing.T) {
				c := r.client(t, name)

				var kerr KRBError

				require.NoError(t, kerr.Unmarshal(c.Exchanges[0].Reply))
				assert.Equal(t, errorcode.KDC_ERR_PREAUTH_REQUIRED, kerr.ErrorCode)

				var hints types.PADataSequence

				require.NoError(t, hints.Unmarshal(kerr.EData))

				req, rep, _ := c.as(t)

				key, _, err := crypto.GetKeyFromPassword(c.Password, req.ReqBody.CName, r.Realm, r.EType, hints)
				require.NoError(t, err)

				var found bool

				for _, pa := range req.PAData {
					if pa.PADataType != patype.PA_ENC_TIMESTAMP {
						continue
					}

					found = true

					var ed types.EncryptedData

					require.NoError(t, ed.Unmarshal(pa.PADataValue))

					b, err := crypto.DecryptEncPart(ed, key, keyusage.AS_REQ_PA_ENC_TIMESTAMP)
					require.NoError(t, err)

					var ts types.PAEncTSEnc

					require.NoError(t, ts.Unmarshal(b))
					assert.WithinDuration(t, time.Unix(c.TGT.AuthTime, 0), ts.PATimestamp, time.Minute)
				}

				assert.True(t, found, "no PA-ENC-TIMESTAMP in the request")
				assert.Equal(t, r.EType, rep.EncPart.EType)
			})
		}
	})
}

// TestMITTGSRepShouldNameTheClientAndService checks what is outside the encrypted part. MIT krb5 armors every TGS
// exchange with FAST, so the encrypted part takes a reply key strengthened as RFC 6113 Section 5.4.3 describes, which
// this library does not implement: https://www.rfc-editor.org/rfc/rfc6113#section-5.4.3
func TestMITTGSRepShouldNameTheClientAndService(t *testing.T) {
	forEachMITClient(t, func(t *testing.T, r mitRealm, c mitClient) {
		req, rep, ok := c.tgs(t)
		if !ok {
			t.Skip("no TGS-REP was issued")
		}

		fast := types.PADataSequence(rep.PAData)
		assert.True(t, fast.Contains(patype.PA_FX_FAST))

		assert.Equal(t, r.Realm, rep.CRealm)
		assert.Equal(t, c.Service.Client.Components, rep.CName.NameString)
		assert.Equal(t, c.Service.Server.Components, rep.Ticket.SName.NameString)
		assert.Equal(t, c.Service.Server.Components, req.ReqBody.SName.NameString)

		// RFC 4120 Section 5.4.1 has the client name "Used only in AS-REQ".
		assert.Empty(t, req.ReqBody.CName.NameString)
	})
}

func TestMITTGSReqAuthenticatorChecksumShouldVerify(t *testing.T) {
	forEachMITClient(t, func(t *testing.T, r mitRealm, c mitClient) {
		req, _, ok := c.tgs(t)
		if !ok {
			t.Skip("no TGS-REP was issued")
		}

		auth := c.authenticator(t, r, req)

		body, err := req.ReqBody.Marshal()
		require.NoError(t, err)

		et, err := crypto.GetChecksumEType(auth.Cksum.CksumType)
		require.NoError(t, err)

		assert.True(t, et.VerifyChecksum(c.TGT.key().KeyValue, body, auth.Cksum.Checksum, keyusage.TGS_REQ_PA_TGS_REQ_AP_REQ_AUTHENTICATOR_CHKSUM))
	})
}

func TestMITServiceTicketShouldDecryptWithTheKeytab(t *testing.T) {
	forEachMITClient(t, func(t *testing.T, r mitRealm, c mitClient) {
		_, rep, ok := c.tgs(t)
		if !ok {
			t.Skip("no TGS-REP was issued")
		}

		name, _ := types.ParseSPNString(strings.TrimSuffix(r.Service, "@"+r.Realm))

		require.NoError(t, rep.Ticket.DecryptEncPart(r.keytab(t, r.ServiceKeytab), &name))
		assert.Equal(t, c.Service.key(), rep.Ticket.DecryptedEncPart.Key)
		assert.Equal(t, c.Service.Client.Components, rep.Ticket.DecryptedEncPart.CName.NameString)

		_, err := rep.Ticket.Valid(time.Duration(1<<63 - 1))
		assert.NoError(t, err)
	})
}

func TestMITKRBErrorsShouldCarryTheirCodes(t *testing.T) {
	testCases := []struct {
		name     string
		expected []int32
	}{
		{name: "preauth", expected: []int32{errorcode.KDC_ERR_PREAUTH_REQUIRED}},
		{name: "expired", expected: []int32{errorcode.KDC_ERR_KEY_EXPIRED}},
		{name: "mistyped", expected: []int32{errorcode.KDC_ERR_PREAUTH_REQUIRED, errorcode.KDC_ERR_PREAUTH_FAILED}},
		{name: "unknown-client", expected: []int32{errorcode.KDC_ERR_C_PRINCIPAL_UNKNOWN}},
		{name: "unknown-service", expected: []int32{errorcode.KDC_ERR_S_PRINCIPAL_UNKNOWN, errorcode.KDC_ERR_S_PRINCIPAL_UNKNOWN}},
	}

	forEachMITRealm(t, func(t *testing.T, r mitRealm) {
		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				var actual []int32

				for _, x := range r.client(t, tc.name).Exchanges {
					var kerr KRBError

					if kerr.Unmarshal(x.Reply) == nil {
						actual = append(actual, kerr.ErrorCode)
						assert.Equal(t, r.Realm, kerr.Realm)
						assert.NotEmpty(t, kerr.Error())
					}
				}

				assert.Equal(t, tc.expected, actual)
			})
		}
	})
}

func anyTime() *config.Config {
	c := config.New()
	c.LibDefaults.Clockskew = time.Duration(1<<63 - 1)

	return c
}

func withoutPAData(pas types.PADataSequence, paType int32) (out types.PADataSequence) {
	for _, pa := range pas {
		if pa.PADataType != paType {
			out = append(out, pa)
		}
	}

	return out
}

type unmarshaler interface {
	Unmarshal(b []byte) error
}

type marshaler interface {
	unmarshaler
	Marshal() ([]byte, error)
}

func mitKDCMessage(t *testing.T, b []byte) (m marshaler) {
	t.Helper()
	require.NotEmpty(t, b)

	switch tag := b[0] & 0x1f; tag {
	case 10:
		m = &ASReq{}
	case 11:
		m = &ASRep{}
	case 12:
		m = &TGSReq{}
	case 13:
		m = &TGSRep{}
	case 30:
		m = &KRBError{}
	default:
		require.Fail(t, "unexpected message", "application tag %d", tag)
	}

	require.NoError(t, m.Unmarshal(b))

	return m
}

type mitHex []byte

func (h *mitHex) UnmarshalText(b []byte) (err error) {
	*h, err = hex.DecodeString(string(b))

	return err
}

type mitRealm struct {
	EType         int32       `json:"enctype"`
	Name          string      `json:"enctype_name"`
	Realm         string      `json:"realm"`
	Service       string      `json:"service"`
	ServiceKeytab string      `json:"service_keytab"`
	KrbtgtKeytab  string      `json:"krbtgt_keytab"`
	Clients       []mitClient `json:"clients"`
}

type mitClient struct {
	Name      string `json:"name"`
	Requested string `json:"requested"`
	Password  string `json:"password"`
	Exchanges []struct {
		Request mitHex `json:"request"`
		Reply   mitHex `json:"reply"`
	} `json:"exchanges"`
	TGT     mitSession `json:"tgt"`
	Service mitSession `json:"service"`
}

type mitSession struct {
	EType    int32   `json:"enctype"`
	Key      mitHex  `json:"key"`
	AuthTime int64   `json:"authtime"`
	EndTime  int64   `json:"endtime"`
	Client   mitName `json:"client"`
	Server   mitName `json:"server"`
}

type mitName struct {
	Components []string `json:"components"`
}

func (c mitSession) key() types.EncryptionKey {
	return types.EncryptionKey{KeyType: c.EType, KeyValue: c.Key}
}

func (r mitRealm) client(t *testing.T, name string) mitClient {
	t.Helper()

	for _, c := range r.Clients {
		if c.Name == name {
			return c
		}
	}

	require.Fail(t, "no such client in the fixture", name)

	return mitClient{}
}

func (r mitRealm) keytab(t *testing.T, b64 string) *keytab.Keytab {
	t.Helper()

	b, err := base64.StdEncoding.DecodeString(b64)
	require.NoError(t, err)

	kt := keytab.New()
	require.NoError(t, kt.Unmarshal(b))

	return kt
}

func (c mitClient) as(t *testing.T) (req ASReq, rep ASRep, ok bool) {
	t.Helper()

	for _, x := range c.Exchanges {
		if rep.Unmarshal(x.Reply) == nil {
			require.NoError(t, req.Unmarshal(x.Request))

			return req, rep, true
		}
	}

	return req, rep, false
}

func (c mitClient) tgs(t *testing.T) (req TGSReq, rep TGSRep, ok bool) {
	t.Helper()

	for _, x := range c.Exchanges {
		if rep.Unmarshal(x.Reply) == nil {
			require.NoError(t, req.Unmarshal(x.Request))

			return req, rep, true
		}
	}

	return req, rep, false
}

func (c mitClient) authenticator(t *testing.T, r mitRealm, req TGSReq) (a types.Authenticator) {
	t.Helper()

	for _, pa := range req.PAData {
		if pa.PADataType != patype.PA_TGS_REQ {
			continue
		}

		var ap APReq

		require.NoError(t, ap.Unmarshal(pa.PADataValue))
		require.NoError(t, ap.Ticket.DecryptEncPart(r.keytab(t, r.KrbtgtKeytab), nil))
		require.Equal(t, c.TGT.key(), ap.Ticket.DecryptedEncPart.Key)

		b, err := crypto.DecryptEncPart(ap.EncryptedAuthenticator, c.TGT.key(), keyusage.TGS_REQ_PA_TGS_REQ_AP_REQ_AUTHENTICATOR)
		require.NoError(t, err)
		require.NoError(t, a.Unmarshal(b))

		return a
	}

	require.Fail(t, "no PA-TGS-REQ in the request")

	return a
}

func forEachMITRealm(t *testing.T, run func(t *testing.T, r mitRealm)) {
	t.Helper()

	crypto.RegisterDeprecatedDes3CbcSha1Kd()
	crypto.RegisterDeprecatedRC4HMAC()
	crypto.RegisterCamellia()

	t.Cleanup(func() {
		crypto.DeleteEType(etypeID.DES3_CBC_SHA1_KD)
		crypto.DeleteEType(etypeID.RC4_HMAC)
		crypto.DeleteEType(etypeID.CAMELLIA128_CTS_CMAC)
		crypto.DeleteEType(etypeID.CAMELLIA256_CTS_CMAC)
		crypto.DeleteChecksumEType(chksumtype.HMAC_SHA1_DES3_KD)
		crypto.DeleteChecksumEType(chksumtype.KERB_CHECKSUM_HMAC_MD5)
		crypto.DeleteChecksumEType(chksumtype.CMAC_CAMELLIA128)
		crypto.DeleteChecksumEType(chksumtype.CMAC_CAMELLIA256)
	})

	b, err := os.ReadFile("../test/testdata/mit/kdc.json")
	require.NoError(t, err)

	var fixture struct {
		Realms []mitRealm `json:"realms"`
	}

	require.NoError(t, json.Unmarshal(b, &fixture))
	require.Len(t, fixture.Realms, 8)

	for _, r := range fixture.Realms {
		t.Run(r.Name, func(t *testing.T) {
			run(t, r)
		})
	}
}

func forEachMITClient(t *testing.T, run func(t *testing.T, r mitRealm, c mitClient)) {
	t.Helper()

	forEachMITRealm(t, func(t *testing.T, r mitRealm) {
		require.NotEmpty(t, r.Clients)

		for _, c := range r.Clients {
			t.Run(fmt.Sprintf("%s/%s", c.Name, c.Requested), func(t *testing.T) {
				run(t, r, c)
			})
		}
	})
}
