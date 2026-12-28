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

func TestUnmarshalSPNEGOInit(t *testing.T) {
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

func TestUnmarshalSPNEGOShouldRefuse(t *testing.T) {
	testCases := []struct {
		name     string
		have     []byte
		expected string
	}{
		{name: "Nil", have: nil, expected: "provided byte array is empty"},
		{name: "Empty", have: []byte{}, expected: "provided byte array is empty"},
		{name: "Truncated", have: []byte{1}, expected: "not a valid SPNEGO token: asn1: syntax error: truncated tag or length"},
		{
			name: "InitWithEmptyMechTypes",
			have: []byte{
				0x60, 0x10,
				0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02,
				0xa0, 0x06, 0x30, 0x04, 0xa0, 0x02, 0x30, 0x00,
			},
			expected: "NegTokenInit does not contain any mechanism types",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var s SPNEGOToken

			assert.EqualError(t, s.Unmarshal(tc.have), tc.expected)
		})
	}
}

func TestUnmarshalSPNEGORespTarg(t *testing.T) {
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

func TestMarshalSPNEGO(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name string
		have string
	}{
		{name: "Init", have: testGSSAPIInit},
		{name: "RespTarg", have: testGSSAPIResp},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			b, err := hex.DecodeString(tc.have)
			require.NoError(t, err)

			var s SPNEGOToken

			require.NoError(t, s.Unmarshal(b))

			mb, err := s.Marshal()
			require.NoError(t, err)

			assert.Equal(t, b, mb)
		})
	}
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

func TestAcceptSecContextInitWithNoMechTypes(t *testing.T) {
	t.Parallel()

	s := SPNEGOService(keytab.New())

	ok, _, status := s.AcceptSecContext(&SPNEGOToken{Init: true})

	assert.False(t, ok)
	assert.Equal(t, gssapi.StatusDefectiveToken, status.Code)
}
