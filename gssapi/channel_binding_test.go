// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package gssapi

import (
	"crypto/md5" //nolint:gosec // Asserts the RFC 1964 mandated digest.
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestChannelBindingBytes(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		have     ChannelBinding
		expected []byte
	}{
		{
			name: "ShouldMarshalRFC1964Layout",
			have: ChannelBinding{
				InitiatorAddrType: AddressTypeIPv4,
				InitiatorAddress:  []byte{10, 0, 0, 1},
				AcceptorAddrType:  AddressTypeIPv4,
				AcceptorAddress:   []byte{10, 0, 0, 2},
				ApplicationData:   []byte("tls-server-end-point:xyz"),
			},
			expected: append([]byte{
				0x02, 0x00, 0x00, 0x00,
				0x04, 0x00, 0x00, 0x00,
				10, 0, 0, 1,
				0x02, 0x00, 0x00, 0x00,
				0x04, 0x00, 0x00, 0x00,
				10, 0, 0, 2,
				0x18, 0x00, 0x00, 0x00,
			}, "tls-server-end-point:xyz"...),
		},
		{
			name: "ShouldWriteLengthsForEmptyFields",
			have: ChannelBinding{ApplicationData: []byte("ab")},
			expected: []byte{
				0, 0, 0, 0,
				0, 0, 0, 0,
				0, 0, 0, 0,
				0, 0, 0, 0,
				2, 0, 0, 0,
				'a', 'b',
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.expected, tc.have.Bytes())
		})
	}
}

func TestChannelBindingBndShouldHashTheMarshalledStructure(t *testing.T) {
	t.Parallel()

	cb := &ChannelBinding{ApplicationData: []byte("ab")}

	assert.Equal(t, md5.Sum(cb.Bytes()), cb.Bnd()) //nolint:gosec
}

func TestChannelBindingShouldBeNilSafe(t *testing.T) {
	t.Parallel()

	var cb *ChannelBinding

	assert.Nil(t, cb.Bytes())
	assert.Equal(t, [16]byte{}, cb.Bnd())
}
