// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package pac_test

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/crypto/etype"
	"github.com/go-krb5/krb5/iana/adtype"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/keytab"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/pac"
	"github.com/go-krb5/krb5/types"
)

const (
	mitPACInfoTypeLogonInfo  uint32 = 1
	mitPACInfoTypeServerSig  uint32 = 6
	mitPACInfoTypeKDCSig     uint32 = 7
	mitPACInfoTypeClientInfo uint32 = 10
)

func TestMITPACShouldBeProcessedWithTheServiceKey(t *testing.T) {
	t.Parallel()

	f := loadMITPACFixture(t)

	for _, c := range f.Contexts {
		if c.SPNEGO {
			continue
		}

		t.Run(c.Name, func(t *testing.T) {
			t.Parallel()

			tkt, p := f.pac(t, c)

			assert.NoError(t, p.ProcessPACInfoBuffers(f.serviceKey(t, tkt), nil, pac.AllowMissingLogonInfo()))
		})
	}
}

func TestMITPACShouldCarryTheBuffersMITSigns(t *testing.T) {
	t.Parallel()

	f := loadMITPACFixture(t)

	for _, c := range f.Contexts {
		if c.SPNEGO {
			continue
		}

		t.Run(c.Name, func(t *testing.T) {
			t.Parallel()

			_, p := f.pac(t, c)

			types := make([]uint32, 0, len(p.Buffers))
			for _, b := range p.Buffers {
				types = append(types, b.ULType)
			}

			assert.Equal(t, int(p.CBuffers), len(p.Buffers))
			assert.Contains(t, types, mitPACInfoTypeClientInfo)
			assert.Contains(t, types, mitPACInfoTypeServerSig)
			assert.Contains(t, types, mitPACInfoTypeKDCSig)
			assert.NotContains(t, types, mitPACInfoTypeLogonInfo)
		})
	}
}

func TestMITPACClientInfoShouldNameTheClient(t *testing.T) {
	t.Parallel()

	f := loadMITPACFixture(t)

	for _, c := range f.Contexts {
		if c.SPNEGO {
			continue
		}

		t.Run(c.Name, func(t *testing.T) {
			t.Parallel()

			tkt, p := f.pac(t, c)

			_ = p.ProcessPACInfoBuffers(f.serviceKey(t, tkt), nil, pac.AllowMissingLogonInfo())

			require.NotNil(t, p.ClientInfo)
			assert.Equal(t, strings.TrimSuffix(f.User, "@"+f.Realm), p.ClientInfo.Name)
			assert.True(t, tkt.DecryptedEncPart.AuthTime.Equal(p.ClientInfo.ClientID.Time()))
		})
	}
}

func TestMITPACServerSignatureShouldVerifyWithTheServiceKey(t *testing.T) {
	t.Parallel()

	f := loadMITPACFixture(t)

	for _, c := range f.Contexts {
		if c.SPNEGO {
			continue
		}

		t.Run(c.Name, func(t *testing.T) {
			t.Parallel()

			tkt, p := f.pac(t, c)
			key := f.serviceKey(t, tkt)

			_ = p.ProcessPACInfoBuffers(key, nil, pac.AllowMissingLogonInfo())

			require.NotNil(t, p.ServerChecksum)

			et := mitChecksumEType(t, p.ServerChecksum.SignatureType)

			assert.True(t, et.VerifyChecksum(key.KeyValue, p.ZeroSigData, p.ServerChecksum.Signature, keyusage.KERB_NON_KERB_CKSUM_SALT))
		})
	}
}

func TestMITPACKDCSignatureShouldVerifyWithTheKrbtgtKey(t *testing.T) {
	t.Parallel()

	f := loadMITPACFixture(t)

	for _, c := range f.Contexts {
		if c.SPNEGO {
			continue
		}

		t.Run(c.Name, func(t *testing.T) {
			t.Parallel()

			tkt, p := f.pac(t, c)

			_ = p.ProcessPACInfoBuffers(f.serviceKey(t, tkt), nil, pac.AllowMissingLogonInfo())

			require.NotNil(t, p.ServerChecksum)
			require.NotNil(t, p.KDCChecksum)

			et := mitChecksumEType(t, p.KDCChecksum.SignatureType)

			krbtgt := types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "krbtgt/"+f.Realm)

			key, _, err := f.keytab(t, f.KrbtgtKeytab).GetEncryptionKey(krbtgt, f.Realm, 0, et.GetETypeID())
			require.NoError(t, err)

			assert.True(t, et.VerifyChecksum(key.KeyValue, p.ServerChecksum.Signature, p.KDCChecksum.Signature, keyusage.KERB_NON_KERB_CKSUM_SALT))
		})
	}
}

type mitPACFixture struct {
	Realm         string          `json:"realm"`
	User          string          `json:"user"`
	ServiceKeytab string          `json:"service_keytab"`
	KrbtgtKeytab  string          `json:"krbtgt_keytab"`
	Contexts      []mitPACContext `json:"contexts"`
}

type mitPACContext struct {
	Name   string      `json:"name"`
	SPNEGO bool        `json:"spnego"`
	Legs   []mitPACLeg `json:"legs"`
}

type mitPACLeg struct {
	From  string `json:"from"`
	Token string `json:"token"`
}

func loadMITPACFixture(t *testing.T) *mitPACFixture {
	t.Helper()

	b, err := os.ReadFile("../test/testdata/mit/contexts.json")
	require.NoError(t, err)

	var f mitPACFixture

	require.NoError(t, json.Unmarshal(b, &f))
	require.NotEmpty(t, f.Contexts)

	return &f
}

func (f *mitPACFixture) keytab(t *testing.T, b64 string) *keytab.Keytab {
	t.Helper()

	b, err := base64.StdEncoding.DecodeString(b64)
	require.NoError(t, err)

	kt := keytab.New()

	require.NoError(t, kt.Unmarshal(b))

	return kt
}

func (f *mitPACFixture) serviceKey(t *testing.T, tkt *messages.Ticket) types.EncryptionKey {
	t.Helper()

	key, _, err := f.keytab(t, f.ServiceKeytab).GetEncryptionKey(tkt.SName, tkt.Realm, tkt.EncPart.KVNO, tkt.EncPart.EType)
	require.NoError(t, err)

	return key
}

func mitChecksumEType(t *testing.T, sigType uint32) etype.EType {
	t.Helper()

	require.LessOrEqual(t, sigType, uint32(math.MaxInt32))

	et, err := crypto.GetChecksumEType(int32(sigType)) //nolint:gosec // Bounded by the assertion above.
	require.NoError(t, err)

	return et
}

func (f *mitPACFixture) pac(t *testing.T, c mitPACContext) (*messages.Ticket, *pac.PACType) {
	t.Helper()

	require.NotEmpty(t, c.Legs)
	require.Equal(t, "initiator", c.Legs[0].From)

	tok, err := hex.DecodeString(c.Legs[0].Token)
	require.NoError(t, err)

	var oid asn1.ObjectIdentifier

	rest, err := asn1.UnmarshalWithParams(tok, &oid, fmt.Sprintf("application,explicit,tag:%v", 0))
	require.NoError(t, err)
	require.Greater(t, len(rest), 2)
	require.Equal(t, []byte{1, 0}, rest[:2])

	var apreq messages.APReq

	require.NoError(t, apreq.Unmarshal(rest[2:]))

	tkt := &apreq.Ticket

	require.NoError(t, tkt.DecryptEncPart(f.keytab(t, f.ServiceKeytab), nil))

	for _, ad := range tkt.DecryptedEncPart.AuthorizationData {
		if ad.ADType != adtype.ADIfRelevant {
			continue
		}

		var inner types.AuthorizationData

		require.NoError(t, inner.Unmarshal(ad.ADData))

		for _, e := range inner {
			if e.ADType != adtype.ADWin2KPAC {
				continue
			}

			var p pac.PACType

			require.NoError(t, p.Unmarshal(e.ADData))

			return tkt, &p
		}
	}

	require.FailNow(t, "the MIT ticket carries no PAC")

	return nil, nil
}
