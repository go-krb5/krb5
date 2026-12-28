// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"encoding/binary"
	"io"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSendTCPRoundTrip(t *testing.T) {
	t.Parallel()

	kdcs := tcpKDC(t, func(req []byte) []byte { return framed(append([]byte("reply to "), req...)) })

	rb, err := dialSendTCP(&net.Dialer{Timeout: time.Second}, kdcs, []byte("request"))

	require.NoError(t, err)
	assert.Equal(t, "reply to request", string(rb))
}

func TestSendTCPRejectsAnOversizedLengthPrefix(t *testing.T) {
	const declared = 512 << 20

	kdcs := tcpKDC(t, func([]byte) []byte {
		hb := make([]byte, 4)
		binary.BigEndian.PutUint32(hb, declared)

		return hb
	})

	var before, after runtime.MemStats

	runtime.GC()
	runtime.ReadMemStats(&before)

	_, err := dialSendTCP(&net.Dialer{Timeout: time.Second}, kdcs, []byte("request"))

	runtime.ReadMemStats(&after)

	assert.Error(t, err)
	assert.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(allocationCeiling),
		"the declared length was allocated before it was validated")
}

func TestSendTCPRejectsAReservedHighBitInTheLengthPrefix(t *testing.T) {
	// RFC 4120 Section 7.2.2: "The high bit of the length is reserved for future expansion and MUST currently be
	// set to zero." RFC 5021 defines what a set bit means, which this library does not implement, so a reply
	// carrying one is refused rather than read as a two gigabyte length.
	kdcs := tcpKDC(t, func([]byte) []byte {
		hb := make([]byte, 4)
		binary.BigEndian.PutUint32(hb, 0x80000004)

		return append(hb, []byte("body")...)
	})

	var before, after runtime.MemStats

	runtime.GC()
	runtime.ReadMemStats(&before)

	_, err := dialSendTCP(&net.Dialer{Timeout: time.Second}, kdcs, []byte("request"))

	runtime.ReadMemStats(&after)

	assert.Error(t, err)
	assert.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(allocationCeiling),
		"a length with the reserved high bit set was allocated as a two gigabyte reply")
}

func TestSendTCPReadsALengthPrefixSplitAcrossSegments(t *testing.T) {
	t.Parallel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}

		defer c.Close()

		hb := make([]byte, 4)
		if _, err = io.ReadFull(c, hb); err != nil {
			return
		}

		req := make([]byte, binary.BigEndian.Uint32(hb))
		if _, err = io.ReadFull(c, req); err != nil {
			return
		}

		body := []byte("a reply split across two segments")

		full := framed(body)

		_, _ = c.Write(full[:2])

		time.Sleep(50 * time.Millisecond)

		_, _ = c.Write(full[2:])
	}()

	rb, err := dialSendTCP(&net.Dialer{Timeout: time.Second}, map[int]string{1: ln.Addr().String()}, []byte("request"))

	require.NoError(t, err)
	assert.Equal(t, "a reply split across two segments", string(rb))
}

func TestDialSendTCPAcceptsACustomDialer(t *testing.T) {
	t.Parallel()

	kdcs := tcpKDC(t, func(req []byte) []byte { return framed(append([]byte("reply to "), req...)) })

	require.NotPanics(t, func() {
		rb, err := dialSendTCP(wrappingDialer{}, kdcs, []byte("request"))

		require.NoError(t, err)
		assert.Equal(t, "reply to request", string(rb))
	})
}

func TestDialSendUDPAcceptsACustomDialerAndLargeReplies(t *testing.T) {
	t.Parallel()

	body := make([]byte, 8192)
	for i := range body {
		body[i] = byte(i)
	}

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)

	t.Cleanup(func() { _ = pc.Close() })

	go func() {
		buf := make([]byte, 65535)

		n, addr, err := pc.ReadFrom(buf)
		if err != nil || n == 0 {
			return
		}

		_, _ = pc.WriteTo(body, addr)
	}()

	require.NotPanics(t, func() {
		rb, err := dialSendUDP(wrappingDialer{}, map[int]string{1: pc.LocalAddr().String()}, []byte("request"))

		require.NoError(t, err)
		assert.Equal(t, body, rb)
	})
}

func tcpKDC(t *testing.T, reply func(req []byte) []byte) map[int]string {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}

		defer c.Close()

		hb := make([]byte, 4)
		if _, err = io.ReadFull(c, hb); err != nil {
			return
		}

		req := make([]byte, binary.BigEndian.Uint32(hb))
		if _, err = io.ReadFull(c, req); err != nil {
			return
		}

		_, _ = c.Write(reply(req))
	}()

	return map[int]string{1: ln.Addr().String()}
}

func framed(b []byte) []byte {
	hb := make([]byte, 4)
	binary.BigEndian.PutUint32(hb, uint32(len(b)))

	return append(hb, b...)
}

type wrappedConn struct {
	net.Conn
}

type wrappingDialer struct{}

func (wrappingDialer) Dial(network, addr string) (net.Conn, error) {
	c, err := net.DialTimeout(network, addr, time.Second)
	if err != nil {
		return nil, err
	}

	return wrappedConn{Conn: c}, nil
}
