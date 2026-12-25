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

	"github.com/go-krb5/krb5/gssapi"
	"github.com/go-krb5/krb5/keytab"
)

const (
	testGSSAPIInit = "608202b606062b0601050502a08202aa308202a6a027302506092a864886f71201020206052b0501050206092a864882f71201020206062b0601050205a2820279048202756082027106092a864886f71201020201006e8202603082025ca003020105a10302010ea20703050000000000a38201706182016c30820168a003020105a10d1b0b544553542e474f4b524235a2233021a003020103a11a30181b04485454501b10686f73742e746573742e676f6b726235a382012b30820127a003020112a103020102a282011904820115d4bd890abc456f44e2e7a2e8111bd6767abf03266dfcda97c629af2ece450a5ae1f145e4a4d1bc2c848e66a6c6b31d9740b26b03cdbd2570bfcf126e90adf5f5ebce9e283ff5086da47b129b14fc0aabd4d1df9c1f3c72b80cc614dfc28783450b2c7b7749651f432b47aaa2ff158c0066b757f3fb00dd7b4f63d68276c76373ecdd3f19c66ebc43a81e577f3c263b878356f57e8d6c4eccd587b81538e70392cf7e73fc12a6f7c537a894a7bb5566c83ac4d69757aa320a51d8d690017aebf952add1889adfc3307b0e6cd8c9b57cf8589fbe52800acb6461c25473d49faa1bdceb8bce3f61db23f9cd6a09d5adceb411e1c4546b30b33331e570fd6bc50aa403557e75f488e759750ea038aab6454667d9b64f41a481d23081cfa003020112a281c70481c4eb593beb5afcb1a2a669d54cb85a3772231559f2d40c9f8f053f218ba6eb084ed7efc467d94b88bcd189dda920d6e675ec001a6a2bca11f0a1de37f2f7ae9929f94a86d625b2ec1b213a88cbae6099dda7b172cd3bd1802cb177ae4554d59277004bfd3435248f55044fe7af7b2c9c5a3c43763278c585395aebe2856cdff9f2569d8b823564ce6be2d19748b910ec06bd3c0a9bc5de51ddcf7d875f1108ca6ad935f52d90cb62a18197d9b8e796bef0fbe1463f61df61cfbce6008ae9e1a2d2314a986d"
	testGSSAPIResp = "a1143012a0030a0100a10b06092a864886f712010202"
)

func TestUnmarshal_SPNEGO_Init(t *testing.T) {
	t.Parallel()

	b, err := hex.DecodeString(testGSSAPIInit)
	require.NoError(t, err)

	var s SPNEGOToken

	require.NoError(t, s.Unmarshal(b))

	assert.True(t, s.Init)
	assert.False(t, s.Resp)
	assert.Equal(t, 4, len(s.NegTokenInit.MechTypes))

	expectMechTypes := []asn1.ObjectIdentifier{
		[]int{1, 2, 840, 113554, 1, 2, 2},
		[]int{1, 3, 5, 1, 5, 2},
		[]int{1, 2, 840, 48018, 1, 2, 2},
		[]int{1, 3, 6, 1, 5, 2, 5},
	}
	assert.Equal(t, expectMechTypes, s.NegTokenInit.MechTypes)
	assert.NotZero(t, len(s.NegTokenInit.MechTokenBytes))
}

func TestUnMarshal_SPNEGO_Empty(t *testing.T) {
	sp := new(SPNEGOToken)

	assert.EqualError(t, sp.Unmarshal(nil), "provided byte array is empty")
	assert.EqualError(t, sp.Unmarshal([]byte{}), "provided byte array is empty")
	assert.EqualError(t, sp.Unmarshal([]byte{1}), "not a valid SPNEGO token: asn1: syntax error: truncated tag or length")
}

func TestUnmarshal_SPNEGO_RespTarg(t *testing.T) {
	t.Parallel()

	b, err := hex.DecodeString(testGSSAPIResp)
	require.NoError(t, err)

	var s SPNEGOToken

	require.NoError(t, s.Unmarshal(b))

	assert.True(t, s.Resp)
	assert.False(t, s.Init)
	assert.Equal(t, asn1.Enumerated(0), s.NegTokenResp.NegState)
	assert.Equal(t, asn1.ObjectIdentifier{1, 2, 840, 113554, 1, 2, 2}, s.NegTokenResp.SupportedMech)
}

func TestMarshal_SPNEGO_Init(t *testing.T) {
	t.Parallel()

	b, err := hex.DecodeString(testGSSAPIInit)
	require.NoError(t, err)

	var s SPNEGOToken

	require.NoError(t, s.Unmarshal(b))

	mb, err := s.Marshal()
	require.NoError(t, err)

	assert.Equal(t, b, mb)
}

func TestMarshal_SPNEGO_RespTarg(t *testing.T) {
	t.Parallel()

	b, err := hex.DecodeString(testGSSAPIResp)
	require.NoError(t, err)

	var s SPNEGOToken

	require.NoError(t, s.Unmarshal(b))

	mb, err := s.Marshal()
	require.NoError(t, err)

	assert.Equal(t, b, mb)
}

func TestSPNEGOClientShouldRetainTokenOptions(t *testing.T) {
	t.Parallel()

	cb := &gssapi.ChannelBinding{ApplicationData: []byte("tls-server-end-point:test")}

	s := SPNEGOClient(nil, "HTTP/host.example.org", ChannelBinding(cb))

	require.Len(t, s.tokenOptions, 1)
	assert.Same(t, cb, newKRB5TokenOptions(s.tokenOptions...).channelBinding)
}

func TestSPNEGOClientShouldDefaultToNoTokenOptions(t *testing.T) {
	t.Parallel()

	s := SPNEGOClient(nil, "HTTP/host.example.org")

	assert.Empty(t, s.tokenOptions)
	assert.Nil(t, newKRB5TokenOptions(s.tokenOptions...).channelBinding)
}

func TestUnmarshal_SPNEGO_InitEmptyMechTypes(t *testing.T) {
	t.Parallel()

	// The SPNEGO OID followed by a NegTokenInit whose mechTypes is a zero length SEQUENCE OF.
	b := []byte{
		0x60, 0x10,
		0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02,
		0xa0, 0x06, 0x30, 0x04, 0xa0, 0x02, 0x30, 0x00,
	}

	var s SPNEGOToken

	assert.EqualError(t, s.Unmarshal(b), "NegTokenInit does not contain any mechanism types")
}

func TestAcceptSecContext_InitWithNoMechTypes(t *testing.T) {
	t.Parallel()

	s := SPNEGOService(keytab.New())

	ok, _, status := s.AcceptSecContext(&SPNEGOToken{Init: true})

	assert.False(t, ok)
	assert.Equal(t, gssapi.StatusDefectiveToken, status.Code)
}
