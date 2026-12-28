// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package gssapi

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAuthenticatorChecksumMarshalShouldProduce24OctetsWithoutDelegation(t *testing.T) {
	t.Parallel()

	c := &AuthenticatorChecksum{Flags: ContextFlagInteg | ContextFlagConf}

	b, err := c.Marshal()
	require.NoError(t, err)

	require.Len(t, b, 24)
	assert.Equal(t, uint32(16), binary.LittleEndian.Uint32(b[:4]))
	assert.Equal(t, make([]byte, 16), b[4:20])
	assert.Equal(t, uint32(ContextFlagInteg|ContextFlagConf), binary.LittleEndian.Uint32(b[20:24]))
}

// TestAuthenticatorChecksumMarshalShouldAppendDelegation asserts the DlgOpt, Dlgth and Deleg fields of RFC 4121
// Section 4.1.1 follow Flags, and that the delegation flag is derived from the field rather than trusted from the
// caller.
func TestAuthenticatorChecksumMarshalShouldAppendDelegation(t *testing.T) {
	t.Parallel()

	deleg := []byte("a marshalled KRB_CRED")

	c := &AuthenticatorChecksum{Flags: ContextFlagInteg, Deleg: deleg}

	b, err := c.Marshal()
	require.NoError(t, err)

	require.Len(t, b, 28+len(deleg))
	assert.Equal(t, uint32(ContextFlagInteg|ContextFlagDeleg), binary.LittleEndian.Uint32(b[20:24]),
		"a non-empty Deleg must set GSS_C_DELEG_FLAG so the field and the flag cannot disagree")
	assert.Equal(t, uint16(1), binary.LittleEndian.Uint16(b[24:26]), "DlgOpt is the delegation option identifier 1")
	assert.Equal(t, uint16(len(deleg)), binary.LittleEndian.Uint16(b[26:28])) //nolint:gosec // G115: a few octets.
	assert.Equal(t, deleg, b[28:])
}

func TestAuthenticatorChecksumMarshalShouldRefuseAnInvalidDelegation(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		have     AuthenticatorChecksum
		expected error
	}{
		{name: "FlagWithoutTheField", have: AuthenticatorChecksum{Flags: ContextFlagInteg | ContextFlagDeleg}, expected: ErrDelegationMissing},
		{name: "FlagWithoutTheFieldAfterMasking", have: AuthenticatorChecksum{Flags: ContextFlagDeleg | ContextFlagAnon}, expected: ErrDelegationMissing},
		{name: "Oversize", have: AuthenticatorChecksum{Deleg: bytes.Repeat([]byte{0xAA}, ChecksumMaxDelegLen+1)}, expected: ErrDelegationTooLarge},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			b, err := tc.have.Marshal()

			require.ErrorIs(t, err, tc.expected)
			assert.Nil(t, b)
		})
	}
}

func TestAuthenticatorChecksumMarshalShouldAcceptTheLargestDelegation(t *testing.T) {
	t.Parallel()

	c := &AuthenticatorChecksum{Deleg: bytes.Repeat([]byte{0xAA}, ChecksumMaxDelegLen)}

	b, err := c.Marshal()
	require.NoError(t, err, "the largest interoperable Deleg must still marshal")
	assert.Len(t, b, 28+ChecksumMaxDelegLen)
}

// TestAuthenticatorChecksumExtsShouldFollowWhicheverFieldIsLast asserts the placement RFC 4121 Section 4.1.1 gives
// Exts: "When delegation is not used, but the Exts field is present, the Exts field starts at octet 24".
func TestAuthenticatorChecksumExtsShouldFollowWhicheverFieldIsLast(t *testing.T) {
	t.Parallel()

	exts := []byte{0xDE, 0xAD, 0xBE, 0xEF}

	testCases := []struct {
		name           string
		have           AuthenticatorChecksum
		expectedOffset int
	}{
		{name: "WithoutDelegation", have: AuthenticatorChecksum{Exts: exts}, expectedOffset: 24},
		{name: "WithDelegation", have: AuthenticatorChecksum{Deleg: []byte("cred"), Exts: exts}, expectedOffset: 32},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			b, err := tc.have.Marshal()
			require.NoError(t, err)
			require.Len(t, b, tc.expectedOffset+len(exts))
			assert.Equal(t, exts, b[tc.expectedOffset:])
		})
	}
}

func TestAuthenticatorChecksumShouldRoundTrip(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name string
		in   AuthenticatorChecksum
	}{
		{"NoDelegation", AuthenticatorChecksum{Bnd: [16]byte{1, 2, 3}, Flags: ContextFlagConf}},
		{"WithDelegation", AuthenticatorChecksum{Bnd: [16]byte{4, 5, 6}, Flags: ContextFlagConf, Deleg: []byte("cred")}},
		{"WithExts", AuthenticatorChecksum{Flags: ContextFlagConf, Exts: []byte{9, 9}}},
		{"WithBoth", AuthenticatorChecksum{Flags: ContextFlagConf, Deleg: []byte("cred"), Exts: []byte{9, 9}}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			b, err := tc.in.Marshal()
			require.NoError(t, err)

			var out AuthenticatorChecksum
			require.NoError(t, out.Unmarshal(b))

			assert.Equal(t, tc.in.Bnd, out.Bnd)
			assert.Equal(t, tc.in.Deleg, out.Deleg)
			assert.Equal(t, tc.in.Exts, out.Exts)
			assert.Equal(t, len(tc.in.Deleg) > 0, out.Delegated())
		})
	}
}

func TestAuthenticatorChecksumUnmarshalShouldTolerateAShortChecksum(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name string
		in   []byte
	}{
		{"Empty", nil},
		{"OneOctetShort", make([]byte, 23)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var c AuthenticatorChecksum

			require.NoError(t, c.Unmarshal(tc.in), "a checksum too short to interpret is not an error here")
			assert.False(t, c.Delegated())
			assert.Nil(t, c.Deleg)
		})
	}
}

func TestAuthenticatorChecksumUnmarshalShouldRejectAnUnsupportedLgth(t *testing.T) {
	t.Parallel()

	b := make([]byte, 24)
	binary.LittleEndian.PutUint32(b[:4], 8)

	var c AuthenticatorChecksum

	err := c.Unmarshal(b)

	var lgthErr ChecksumLgthError

	require.ErrorAs(t, err, &lgthErr)
	assert.Equal(t, uint32(8), lgthErr.Lgth)
	assert.Contains(t, err.Error(), "declares a Bnd length of 8 rather than 16")
	assert.False(t, c.Delegated(), "the struct is left zeroed when the layout cannot be interpreted")
}

func TestAuthenticatorChecksumUnmarshalShouldRejectMalformedDelegation(t *testing.T) {
	t.Parallel()

	delegChecksum := func(mutate func([]byte)) []byte {
		c := &AuthenticatorChecksum{Deleg: []byte("cred")}
		b, err := c.Marshal()
		require.NoError(t, err)
		mutate(b)

		return b
	}

	testCases := []struct {
		name        string
		in          []byte
		expectedMsg string
	}{
		{
			name:        "TruncatedBeforeDlgth",
			in:          delegChecksum(func(b []byte) {})[:26],
			expectedMsg: "too short to carry the delegation fields",
		},
		{
			name:        "WrongDlgOpt",
			in:          delegChecksum(func(b []byte) { binary.LittleEndian.PutUint16(b[24:26], 2) }),
			expectedMsg: "delegation option identifier 2 rather than 1",
		},
		{
			name:        "DlgthPastTheEnd",
			in:          delegChecksum(func(b []byte) { binary.LittleEndian.PutUint16(b[26:28], 4096) }),
			expectedMsg: "declares a Deleg length of 4096",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var c AuthenticatorChecksum

			err := c.Unmarshal(tc.in)

			require.ErrorIs(t, err, ErrDelegationMalformed)
			assert.Contains(t, err.Error(), tc.expectedMsg)
		})
	}
}

// TestAuthenticatorChecksumMarshalShouldMaskTheFlags asserts the sender obligation of RFC 4121 Section
// 4.1.1.1: "Undefined flag values MUST be cleared by the sender, and unknown flags MUST be ignored by the
// receiver." Before this mask existed, ContextFlagAnon and any high bit a caller passed reached the wire.
//
// The mask must not break Windows or MIT either. RFC 4121 Section 4.1.1.1 reserves flag values 4096 to 524288 "for
// use with legacy vendor-specific extensions to this mechanism", and that is where the RFC 4757 Section 7.1 flags
// MS-KILE sets in this field live: GSS_C_DCE_STYLE 0x1000, GSS_C_IDENTIFY_FLAG 0x2000 and GSS_C_EXTENDED_ERROR_FLAG
// 0x4000, plus MIT's GSS_C_DELEG_POLICY_FLAG 0x8000. Clearing those would be a conformance fix that broke
// interoperation.
func TestAuthenticatorChecksumMarshalShouldMaskTheFlags(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		have     uint32
		expected uint32
	}{
		{name: "ShouldClearAnonTransAndTheUndefinedHighBit", have: ContextFlagInteg | ContextFlagConf | ContextFlagAnon | 0x00000100 | 0x80000000, expected: ContextFlagInteg | ContextFlagConf},
		{name: "ShouldClearTheBitAboveTheReservedRange", have: ContextFlagInteg | 1<<20, expected: ContextFlagInteg},
		{name: "ShouldPreserveGSSCDCEStyle", have: ContextFlagInteg | 0x1000, expected: ContextFlagInteg | 0x1000},
		{name: "ShouldPreserveGSSCIdentify", have: ContextFlagInteg | 0x2000, expected: ContextFlagInteg | 0x2000},
		{name: "ShouldPreserveGSSCExtendedError", have: ContextFlagInteg | 0x4000, expected: ContextFlagInteg | 0x4000},
		{name: "ShouldPreserveGSSCDelegPolicy", have: ContextFlagInteg | 0x8000, expected: ContextFlagInteg | 0x8000},
		{name: "ShouldPreserveReservedRangeLowBit", have: ContextFlagInteg | 1<<12, expected: ContextFlagInteg | 1<<12},
		{name: "ShouldPreserveReservedRangeHighBit", have: ContextFlagInteg | 1<<19, expected: ContextFlagInteg | 1<<19},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			c := &AuthenticatorChecksum{Flags: tc.have}

			b, err := c.Marshal()
			require.NoError(t, err)

			assert.Equal(t, tc.expected, binary.LittleEndian.Uint32(b[20:24]))
		})
	}
}
