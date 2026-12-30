// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package credentials

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"time"
)

type kcmConn struct {
	net.Conn
}

func (k kcmConn) call(op uint16, args ...[]byte) ([]byte, error) {
	req := binary.BigEndian.AppendUint16([]byte{0, 0, 0, 0, 2, 0}, op)
	for _, a := range args {
		req = append(req, a...)
	}

	n := len(req) - 4
	if n < 0 || n > kcmMaxReply {
		return nil, fmt.Errorf("kcm request of %d bytes is too large", n)
	}

	binary.BigEndian.PutUint32(req, uint32(n))

	if _, err := k.Write(req); err != nil {
		return nil, err
	}

	var h [8]byte
	if _, err := io.ReadFull(k, h[:]); err != nil {
		return nil, err
	}

	if code := binary.BigEndian.Uint32(h[4:]); code != 0 {
		return nil, fmt.Errorf("kcm error code %#x", code)
	}

	size := binary.BigEndian.Uint32(h[:4])
	// ASVS v5.0.0-1.4.2 (L2 / FULL): the length from the daemon is checked before memory is allocated for it.
	if size < 4 || size > kcmMaxReply {
		return nil, fmt.Errorf("kcm reply of %d bytes is malformed", size)
	}

	b := make([]byte, size)
	if _, err := io.ReadFull(k, b); err != nil {
		return nil, err
	}

	switch code := binary.BigEndian.Uint32(b); code {
	case 0:
		return b[4:], nil
	case kcmErrNoCache:
		return nil, errKCMNoCache
	default:
		return nil, fmt.Errorf("kcm error code %#x", code)
	}
}

// ASVS v5.0.0-13.3.1 (L2 / FULL): a daemon keeps the tickets and controls who can access them, rather than a file.
func loadKCMCCache(socket, name string) (*CCache, error) {
	if socket == "-" {
		return nil, errors.New("kcm is disabled by kcm_socket")
	}

	conn, err := net.DialTimeout("unix", socket, kcmTimeout)
	if err != nil {
		return nil, err
	}
	// ASVS v5.0.0-1.4.3 (L2 / FULL): the connection is closed on every path.
	defer conn.Close()
	// Bounds the whole load, as a daemon may never answer.
	//
	// ASVS v5.0.0-13.2.6 (L3 / FULL): the whole load has 10 seconds, so a daemon that doesn't answer can't block the
	// caller.
	if err := conn.SetDeadline(time.Now().Add(kcmTimeout)); err != nil {
		return nil, err
	}

	k := kcmConn{conn}
	if name == "" {
		b, err := k.call(kcmOpGetDefaultCache)
		if err != nil {
			return nil, err
		}

		name, _, _ = strings.Cut(string(b), "\x00")
	}

	arg := append([]byte(name), 0)
	p, err := k.call(kcmOpGetPrincipal, arg)
	// Heimdal answers a missing cache with no principal.
	if err == nil && len(p) == 0 {
		err = errKCMNoCache
	}

	if err != nil {
		return nil, fmt.Errorf("credential cache KCM:%s: %w", name, err)
	}

	ids, err := k.call(kcmOpGetCredUUIDList, arg)
	if err != nil {
		return nil, err
	}
	// ASVS v5.0.0-2.2.1 (L1 / FULL): a list that isn't made of whole identifiers is refused.
	if len(ids)%kcmUUIDLen != 0 {
		return nil, fmt.Errorf("kcm uuid list of %d bytes", len(ids))
	}
	// KCM encodes principals and credentials as a v4 cache file does.
	b := append([]byte{5, 4, 0, 0}, p...)

	for id := range slices.Chunk(ids, kcmUUIDLen) {
		cred, err := k.call(kcmOpGetCredByUUID, arg, id)
		if err != nil {
			return nil, err
		}

		b = append(b, cred...)
	}

	c := new(CCache)
	if err := c.Unmarshal(b); err != nil {
		return nil, err
	}

	return c, nil
}
