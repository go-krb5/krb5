// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

//nolint:gosec // This is only for tests.
package ldap

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

// Conn is a connection of a client or a server.
type Conn struct {
	net.Conn

	id byte
}

// Element is one in BER.
type Element struct {
	Tag   byte
	Value []byte
}

// Bind sends a bind request with a token, and returns the result code and the token of the response.
func (c *Conn) Bind(t *testing.T, mechanism string, token []byte) (code byte, reply []byte) {
	t.Helper()

	response := c.Request(t, BER(0x60, BER(0x02, []byte{3}), BER(0x04), BER(0xA3, BER(0x04, []byte(mechanism)), BER(0x04, token))))
	require.Equal(t, byte(0x61), response.Tag)

	fields := Elements(t, response.Value)

	for _, f := range fields {
		if f.Tag == 0x87 {
			reply = f.Value
		}
	}

	require.Contains(t, []byte{0, SASLBindInProgress}, fields[0].Value[0], string(fields[2].Value))

	return fields[0].Value[0], reply
}

// Credentials receives a bind request for the mechanism, and returns its token.
func (c *Conn) Credentials(t *testing.T, mechanism string) []byte {
	t.Helper()

	message := c.Receive(t)
	require.Equal(t, byte(0x60), message[1].Tag)

	c.id = message[0].Value[0]

	sasl := Elements(t, Elements(t, message[1].Value)[2].Value)
	require.Equal(t, mechanism, string(sasl[0].Value))

	if len(sasl) == 1 {
		return nil
	}

	return sasl[1].Value
}

// Respond answers the last bind request.
func (c *Conn) Respond(t *testing.T, code byte, token []byte) {
	t.Helper()

	c.Send(t, c.id, BER(0x61, BER(0x0A, []byte{code}), BER(0x04), BER(0x04), BER(0x87, token)))
}

// Request sends an operation and returns the one in the response.
func (c *Conn) Request(t *testing.T, operation []byte) Element {
	t.Helper()

	c.id++
	c.Send(t, c.id, operation)

	return c.Receive(t)[1]
}

// Send sends an operation in a message.
func (c *Conn) Send(t *testing.T, id byte, operation []byte) {
	t.Helper()

	_, err := c.Write(BER(0x30, BER(0x02, []byte{id}), operation))
	require.NoError(t, err)
}

// Receive receives a message, and returns its parts.
func (c *Conn) Receive(t *testing.T) []Element {
	t.Helper()

	return Elements(t, next(t, c).Value)
}

// BER encodes an element.
func BER(tag byte, parts ...[]byte) []byte {
	value := bytes.Join(parts, nil)

	return append(binary.BigEndian.AppendUint32([]byte{tag, 0x84}, uint32(len(value))), value...)
}

// Elements decodes the elements in b.
func Elements(t *testing.T, b []byte) (es []Element) {
	t.Helper()

	for r := bytes.NewReader(b); r.Len() > 0; {
		es = append(es, next(t, r))
	}

	return es
}

func next(t *testing.T, r io.Reader) Element {
	t.Helper()

	head := make([]byte, 2)
	_, err := io.ReadFull(r, head)
	require.NoError(t, err)

	size := uint64(head[1])

	if head[1] > 0x80 {
		length := make([]byte, 8)
		_, err = io.ReadFull(r, length[8-head[1]&0x7F:])
		require.NoError(t, err)

		size = binary.BigEndian.Uint64(length)
	}

	value := make([]byte, size)
	_, err = io.ReadFull(r, value)
	require.NoError(t, err)

	return Element{Tag: head[0], Value: value}
}
