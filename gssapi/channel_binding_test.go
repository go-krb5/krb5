// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package gssapi

import (
	"crypto/md5" //nolint:gosec // Asserts the RFC 1964 mandated digest.
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestChannelBindingBytesShouldMarshalRFC1964Layout(t *testing.T) {
	t.Parallel()

	cb := &ChannelBinding{
		InitiatorAddrType: AddressTypeIPv4,
		InitiatorAddress:  []byte{10, 0, 0, 1},
		AcceptorAddrType:  AddressTypeIPv4,
		AcceptorAddress:   []byte{10, 0, 0, 2},
		ApplicationData:   []byte("tls-server-end-point:xyz"),
	}

	expected := make([]byte, 0, 52)
	expected = append(expected,
		0x02, 0x00, 0x00, 0x00,
		0x04, 0x00, 0x00, 0x00,
		10, 0, 0, 1,
		0x02, 0x00, 0x00, 0x00,
		0x04, 0x00, 0x00, 0x00,
		10, 0, 0, 2,
		0x18, 0x00, 0x00, 0x00,
	)
	expected = append(expected, []byte("tls-server-end-point:xyz")...)

	assert.Equal(t, expected, cb.Bytes())
}

func TestChannelBindingBytesShouldWriteLengthsForEmptyFields(t *testing.T) {
	t.Parallel()

	cb := &ChannelBinding{ApplicationData: []byte("ab")}

	assert.Equal(t, []byte{
		0, 0, 0, 0,
		0, 0, 0, 0,
		0, 0, 0, 0,
		0, 0, 0, 0,
		2, 0, 0, 0,
		'a', 'b',
	}, cb.Bytes())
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
