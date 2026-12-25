// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package spnego

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/x/encoding/asn1"
)

const (
	testNegTokenInit = "a08202aa308202a6a027302506092a864886f71201020206052b0501050206092a864882f71201020206062b0601050205a2820279048202756082027106092a864886f71201020201006e8202603082025ca003020105a10302010ea20703050000000000a38201706182016c30820168a003020105a10d1b0b544553542e474f4b524235a2233021a003020103a11a30181b04485454501b10686f73742e746573742e676f6b726235a382012b30820127a003020112a103020102a282011904820115d4bd890abc456f44e2e7a2e8111bd6767abf03266dfcda97c629af2ece450a5ae1f145e4a4d1bc2c848e66a6c6b31d9740b26b03cdbd2570bfcf126e90adf5f5ebce9e283ff5086da47b129b14fc0aabd4d1df9c1f3c72b80cc614dfc28783450b2c7b7749651f432b47aaa2ff158c0066b757f3fb00dd7b4f63d68276c76373ecdd3f19c66ebc43a81e577f3c263b878356f57e8d6c4eccd587b81538e70392cf7e73fc12a6f7c537a894a7bb5566c83ac4d69757aa320a51d8d690017aebf952add1889adfc3307b0e6cd8c9b57cf8589fbe52800acb6461c25473d49faa1bdceb8bce3f61db23f9cd6a09d5adceb411e1c4546b30b33331e570fd6bc50aa403557e75f488e759750ea038aab6454667d9b64f41a481d23081cfa003020112a281c70481c4d67ba2ae4cf5d917caab1d863605249320e90482563662ed92408a543b6ad5edeb8f9375e9060a205491df082fd2a5fec93dfb76f41012bb60cae20f07adbb77a1aa56f0521f36e1ea10dc9fb762902b254dd7664d0bcc6f751f2003e41990af1b4330d10477bfad638b9f0b704ac80cc47731f8ec8d801762bad8884b8de90adb1dbe7fc7b0ffafd38fb5eb8b6547cee30d89873281ce63ad70042a13478b1a7c2bdde0f223ace62dbb84e2d06f1070f4265f66e0544449335e2fcc4d0aee5bf81c5999"
	testNegTokenResp = "a1143012a0030a0100a10b06092a864886f712010202"
)

func TestUnmarshal_negTokenInit(t *testing.T) {
	t.Parallel()

	b, err := hex.DecodeString(testNegTokenInit)
	require.NoError(t, err)

	isInit, nt, err := UnmarshalNegToken(b)
	require.NoError(t, err)

	assert.IsType(t, NegTokenInit{}, nt)
	assert.True(t, isInit)

	nInit := nt.(NegTokenInit)
	assert.Equal(t, 4, len(nInit.MechTypes))

	expectMechTypes := []asn1.ObjectIdentifier{
		[]int{1, 2, 840, 113554, 1, 2, 2},
		[]int{1, 3, 5, 1, 5, 2},
		[]int{1, 2, 840, 48018, 1, 2, 2},
		[]int{1, 3, 6, 1, 5, 2, 5},
	}
	assert.Equal(t, expectMechTypes, nInit.MechTypes)
}

func TestMarshal_negTokenInit(t *testing.T) {
	t.Parallel()

	b, err := hex.DecodeString(testNegTokenInit)
	require.NoError(t, err)

	_, nt, err := UnmarshalNegToken(b)
	require.NoError(t, err)

	nInit := nt.(NegTokenInit)

	mb, err := nInit.Marshal()
	require.NoError(t, err)

	assert.Equal(t, b, mb)
}

func TestUnmarshal_negTokenResp(t *testing.T) {
	t.Parallel()

	b, err := hex.DecodeString(testNegTokenResp)
	require.NoError(t, err)

	isInit, nt, err := UnmarshalNegToken(b)
	require.NoError(t, err)

	assert.IsType(t, NegTokenResp{}, nt)
	assert.False(t, isInit)

	nResp := nt.(NegTokenResp)
	assert.Equal(t, asn1.Enumerated(0), nResp.NegState)
	assert.Equal(t, asn1.ObjectIdentifier{1, 2, 840, 113554, 1, 2, 2}, nResp.SupportedMech)
}

func TestMarshal_negTokenResp(t *testing.T) {
	t.Parallel()

	b, err := hex.DecodeString(testNegTokenResp)
	require.NoError(t, err)

	_, nt, err := UnmarshalNegToken(b)
	require.NoError(t, err)

	nResp := nt.(NegTokenResp)

	mb, err := nResp.Marshal()
	require.NoError(t, err)

	assert.Equal(t, b, mb)
}

func TestUnmarshal_negTokenInitWithReqFlags(t *testing.T) {
	mhex := "a01e301ca00d300b06092a864886f712010202a10403020176a2050403010203"

	mb, err := hex.DecodeString(mhex)
	require.NoError(t, err)

	var m NegTokenInit

	require.NoError(t, m.Unmarshal(mb))

	assert.Equal(t, 3, len(m.MechTokenBytes))
}

func TestUnmarshal_negTokenInitEmptyMechTypes(t *testing.T) {
	t.Parallel()

	// A NegTokenInit whose mechTypes is a zero length SEQUENCE OF. RFC 4178 Section 4.2.1 defines the field as
	// "one or more security mechanisms available for the initiator", so an empty list is malformed.
	b := []byte{0xa0, 0x06, 0x30, 0x04, 0xa0, 0x02, 0x30, 0x00}

	_, _, err := UnmarshalNegToken(b)
	assert.EqualError(t, err, "NegTokenInit does not contain any mechanism types")
}
