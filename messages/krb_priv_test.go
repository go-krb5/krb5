// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package messages

import (
	"encoding/hex"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/iana"
	"github.com/go-krb5/krb5/iana/addrtype"
	"github.com/go-krb5/krb5/iana/msgtype"
	"github.com/go-krb5/krb5/test/testdata"
	"github.com/go-krb5/krb5/types"
)

func TestUnmarshalKRBPriv(t *testing.T) {
	t.Parallel()

	var a KRBPriv

	b, err := hex.DecodeString(testdata.MarshaledKRB5priv)
	require.NoError(t, err)

	require.NoError(t, a.Unmarshal(b))

	assert.Equal(t, iana.PVNO, a.PVNO)
	assert.Equal(t, msgtype.KRB_PRIV, a.MsgType)
	assert.Equal(t, iana.PVNO, a.EncPart.KVNO)
	assert.Equal(t, testdata.TEST_ETYPE, a.EncPart.EType)
	assert.Equal(t, []byte(testdata.TEST_CIPHERTEXT), a.EncPart.Cipher)
}

func TestUnmarshalEncPrivPart(t *testing.T) {
	t.Parallel()

	var a EncKrbPrivPart

	b, err := hex.DecodeString(testdata.MarshaledKRB5enc_priv_part)
	require.NoError(t, err)

	require.NoError(t, a.Unmarshal(b))

	tt, err := time.Parse(testdata.TEST_TIME_FORMAT, testdata.TEST_TIME)
	require.NoError(t, err)

	assert.Equal(t, "krb5data", string(a.UserData))
	assert.Equal(t, tt, a.Timestamp)
	assert.Equal(t, 123456, a.Usec)
	assert.Equal(t, int64(17), a.SequenceNumber)
	assert.Equal(t, addrtype.IPv4, a.SAddress.AddrType)
	assert.Equal(t, "12d00023", hex.EncodeToString(a.SAddress.Address))
	assert.Equal(t, addrtype.IPv4, a.RAddress.AddrType)
	assert.Equal(t, "12d00023", hex.EncodeToString(a.RAddress.Address))
}

func TestUnmarshalEncPrivPart_optionalsNULL(t *testing.T) {
	t.Parallel()

	var a EncKrbPrivPart

	b, err := hex.DecodeString(testdata.MarshaledKRB5enc_priv_partOptionalsNULL)
	require.NoError(t, err)

	require.NoError(t, a.Unmarshal(b))

	assert.Equal(t, "krb5data", string(a.UserData))
	assert.Equal(t, addrtype.IPv4, a.SAddress.AddrType)
	assert.Equal(t, "12d00023", hex.EncodeToString(a.SAddress.Address))
}

func TestMarshalKRBPriv(t *testing.T) {
	t.Parallel()

	var a KRBPriv

	b, err := hex.DecodeString(testdata.MarshaledKRB5priv)
	require.NoError(t, err)

	require.NoError(t, a.Unmarshal(b))

	mb, err := a.Marshal()
	require.NoError(t, err)

	assert.Equal(t, b, mb)

	be, err := hex.DecodeString(testdata.MarshaledKRB5enc_priv_part)
	require.NoError(t, err)

	require.NoError(t, a.DecryptedEncPart.Unmarshal(be))

	mb, err = a.Marshal()
	require.NoError(t, err)

	assert.Equal(t, b, mb)
}

func TestKRBPriv_EncryptEncPart(t *testing.T) {
	t.Parallel()

	var a KRBPriv

	b, err := hex.DecodeString(testdata.MarshaledKRB5priv)
	require.NoError(t, err)

	require.NoError(t, a.Unmarshal(b))

	b, err = hex.DecodeString(testdata.MarshaledKRB5enc_priv_part)
	require.NoError(t, err)

	require.NoError(t, a.DecryptedEncPart.Unmarshal(b))

	key := types.EncryptionKey{
		KeyType:  int32(18),
		KeyValue: []byte("12345678901234567890123456789012"),
	}

	require.NoError(t, a.EncryptEncPart(key))
}

func TestKRBPrivEncryptEncPartShouldOmitTheKeyVersion(t *testing.T) {
	t.Parallel()

	var a KRBPriv

	b, err := hex.DecodeString(testdata.MarshaledKRB5enc_priv_part)
	require.NoError(t, err)

	require.NoError(t, a.DecryptedEncPart.Unmarshal(b))

	a = NewKRBPriv(a.DecryptedEncPart)

	require.NoError(t, a.EncryptEncPart(types.EncryptionKey{
		KeyType:  int32(18),
		KeyValue: []byte("12345678901234567890123456789012"),
	}))
	assert.Zero(t, a.EncPart.KVNO)

	mb, err := a.Marshal()
	require.NoError(t, err)

	var m KRBPriv

	require.NoError(t, m.Unmarshal(mb))

	eb, err := asn1.Marshal(m.EncPart)
	require.NoError(t, err)

	var raw struct {
		EType  int           `asn1:"explicit,tag:0"`
		KVNO   asn1.RawValue `asn1:"explicit,optional,tag:1"`
		Cipher []byte        `asn1:"explicit,tag:2"`
	}

	_, err = asn1.Unmarshal(eb, &raw)
	require.NoError(t, err)
	assert.Empty(t, raw.KVNO.FullBytes)
}

func TestKRBPrivUnmarshalShouldNotAcceptADecryptedEncPart(t *testing.T) {
	t.Parallel()

	b, err := hex.DecodeString(testdata.MarshaledKRB5priv)
	require.NoError(t, err)

	forged, err := asn1.Marshal(EncKrbPrivPart{
		UserData: []byte("attacker supplied"),
		SAddress: types.HostAddress{AddrType: addrtype.IPv4, Address: []byte{127, 0, 0, 1}},
	}, asn1.WithMarshalSlicePreserveTypes(true), asn1.WithMarshalSliceAllowStrings(true))
	require.NoError(t, err)

	var k KRBPriv

	if err := k.Unmarshal(appendToSequence(t, b, forged)); err == nil {
		assert.Empty(t, k.DecryptedEncPart.UserData,
			"user data appended to the wire message became its decrypted part")
	}
}
