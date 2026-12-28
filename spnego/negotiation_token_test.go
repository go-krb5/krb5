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
