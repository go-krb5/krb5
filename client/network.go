// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/go-krb5/krb5/iana/errorcode"
	"github.com/go-krb5/krb5/messages"
)

// ASVS v5.0.0-16.5.2 (L2 / FULL): the next KDC and then the other transport are tried, and it is an error if all fail.
func (cl *Client) sendToKDC(b []byte, realm string) (rb []byte, err error) {
	// RFC4120 §8.1 (MUST / FULL): both UDP and TCP are supported.
	if cl.Config.LibDefaults.UDPPreferenceLimit == 1 {
		if rb, err = cl.sendKDCTCP(realm, b); err != nil {
			if e, ok := err.(messages.KRBError); ok {
				return rb, e
			}

			return rb, fmt.Errorf("communication error with KDC via TCP: %w", err)
		}

		return rb, nil
	}

	var errtcp, errudp error

	// MS-KILE §2.1 (SHOULD / FULL): UDP is tried first, and TCP for messages above the limit of udp_preference_limit.
	if len(b) <= cl.Config.LibDefaults.UDPPreferenceLimit {
		// RFC4120 §7.2.1 (SHOULD / FULL): a request is sent with UDP when it is not longer than udp_preference_limit.
		// RFC4120 §7.2.2 (MAY / FULL): a request is sent with UDP first when it is not longer than
		// udp_preference_limit.
		if rb, err = cl.sendKDCUDP(realm, b); err != nil {
			// RFC4120 §7.2.1 (MUST / FULL): the request is sent again with TCP when the KDC says that the response is
			// too big for UDP.
			// MS-KILE §3.1.5.5 (MUST / FULL): after KRB_ERR_RESPONSE_TOO_BIG the request is sent again with TCP.
			if e, ok := err.(messages.KRBError); ok && e.ErrorCode != errorcode.KRB_ERR_RESPONSE_TOO_BIG {
				return rb, e
			}

			errudp = err

			if rb, err = cl.sendKDCTCP(realm, b); err != nil {
				if e, ok := err.(messages.KRBError); ok {
					return rb, e
				}

				errtcp = err

				return rb, fmt.Errorf("failed to communicate with KDC. Attempts made with UDP (%v) and then TCP (%v)", errudp, errtcp)
			}
		}

		return rb, nil
	}

	if rb, err = cl.sendKDCTCP(realm, b); err != nil {
		if e, ok := err.(messages.KRBError); ok {
			return rb, e
		}

		errtcp = err

		if rb, err = cl.sendKDCUDP(realm, b); err != nil {
			if e, ok := err.(messages.KRBError); ok {
				return rb, e
			}

			errudp = err

			return rb, fmt.Errorf("failed to communicate with KDC. Attempts made with TCP (%v) and then UDP (%v)", errtcp, errudp)
		}
	}

	return rb, nil
}

func (cl *Client) sendKDCUDP(realm string, b []byte) (rb []byte, err error) {
	// RFC4120 §7.2.1 (SHOULD / FULL): the address and port are found with KDC discovery.
	_, kdcs, err := cl.Config.GetKDCs(realm, false)
	if err != nil {
		return nil, err
	}

	if rb, err = dialSendUDP(cl.settings.dialer, kdcs, b); err != nil {
		return nil, err
	}

	return checkForKRBError(rb)
}

// MS-KILE §3.2.6 (INFO / PARTIAL): a KDC that does not reply in five seconds is skipped for the next one. Each is only
// tried once, and the time does not grow.
func dialSendUDP(dialer Dialer, kdcs map[int]string, b []byte) (rb []byte, err error) {
	var errs []string

	// RFC2782 §5 (MUST / FULL): the servers are tried in the order of their priority until one answers.
	// RFC2782 §9 (SHOULD / PARTIAL): the dialer looks up the addresses of a server, but only the first one is tried
	// with UDP, as connecting to it does not fail when nothing answers there.
	for i := 1; i <= len(kdcs); i++ {
		var conn net.Conn

		if conn, err = dialer.Dial("udp", kdcs[i]); err != nil {
			errs = append(errs, fmt.Sprintf("error establishing connection to %s: %v", kdcs[i], err))

			continue
		}

		// ASVS v5.0.0-13.2.6 (L3 / FULL): each KDC gets one attempt, with 5 seconds for the exchange.
		if err = conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			errs = append(errs, fmt.Sprintf("error setting deadline on connection to %s: %v", kdcs[i], err))

			conn.Close()

			continue
		}

		// RFC4120 §3.1.2 (INFO / PARTIAL): a datagram can be lost. It is not sent to the same KDC again, only to the
		// next one and then over TCP.
		if rb, err = sendUDP(conn, b); err != nil {
			errs = append(errs, fmt.Sprintf("error sending to %s: %v", kdcs[i], err))

			continue
		}

		return rb, nil
	}

	return nil, fmt.Errorf("error sending to a KDC: %s", strings.Join(errs, "; "))
}

func sendUDP(conn net.Conn, b []byte) ([]byte, error) {
	var r []byte

	// ASVS v5.0.0-1.4.3 (L2 / FULL): the connection is closed on every path.
	defer conn.Close()

	_, err := conn.Write(b)
	if err != nil {
		return r, fmt.Errorf("error sending to (%s): %w", conn.RemoteAddr().String(), err)
	}

	// Sized to the largest datagram that can arrive. A shorter buffer does not fail on a larger reply, it
	// silently discards the remainder, and an Active Directory reply carrying a PAC routinely exceeds a few
	// kilobytes.
	udpbuf := make([]byte, maxUDPReply)

	n, err := conn.Read(udpbuf)

	r = udpbuf[:n]
	if err != nil {
		return r, fmt.Errorf("sending over UDP failed to %s: %w", conn.RemoteAddr().String(), err)
	}

	if len(r) < 1 {
		return r, fmt.Errorf("no response data from %s", conn.RemoteAddr().String())
	}

	return r, nil
}

func (cl *Client) sendKDCTCP(realm string, b []byte) ([]byte, error) {
	var r []byte

	// RFC4120 §7.2.2 (SHOULD / FULL): the address and port are found with KDC discovery.
	_, kdcs, err := cl.Config.GetKDCs(realm, true)
	if err != nil {
		return r, err
	}

	r, err = dialSendTCP(cl.settings.dialer, kdcs, b)
	if err != nil {
		return r, err
	}

	return checkForKRBError(r)
}

// MS-KILE §3.2.6 (INFO / PARTIAL): a KDC that does not reply in five seconds is skipped for the next one. Each is only
// tried once, and the time does not grow.
func dialSendTCP(dialer Dialer, kdcs map[int]string, b []byte) ([]byte, error) {
	var errs []string

	// RFC2782 §5 (MUST / FULL): the servers are tried in the order of their priority until one answers.
	// RFC2782 §9 (SHOULD / FULL): the dialer looks up the addresses of a server and tries each of them.
	// RFC2782 §10 (MUST / FULL): the dialer looks up the addresses of a server, whether or not they came with the SRV
	// records.
	for i := 1; i <= len(kdcs); i++ {
		conn, err := dialer.Dial("tcp", kdcs[i])
		if err != nil {
			errs = append(errs, fmt.Sprintf("error establishing connection to %s: %v", kdcs[i], err))
			continue
		}

		// ASVS v5.0.0-13.2.6 (L3 / FULL): each KDC gets one attempt, with 5 seconds for the exchange.
		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			errs = append(errs, fmt.Sprintf("error setting deadline on connection to %s: %v", kdcs[i], err))

			conn.Close()

			continue
		}

		rb, err := sendTCP(conn, b)
		if err != nil {
			errs = append(errs, fmt.Sprintf("error sending to %s: %v", kdcs[i], err))
			continue
		}

		return rb, nil
	}

	return nil, fmt.Errorf("error sending to a KDC: %s", strings.Join(errs, "; "))
}

func sendTCP(conn net.Conn, b []byte) ([]byte, error) {
	// ASVS v5.0.0-1.4.3 (L2 / FULL): the connection is closed on every path.
	// RFC6251 §2 (MUST / FULL): the connection is not used again after the exchange. One of crypto/tls, which a Dialer
	// can supply, sends close_notify when it is closed.
	// RFC4120 §7.2.2 (MUST / FULL): each exchange has a connection of its own, so the KDC can close it after its
	// response.
	// RFC4120 §7.2.2 (SHOULD / FULL): the connection is closed after the response.
	defer conn.Close()

	var r []byte
	// RFC 4120 7.2.2 specifies the first 4 bytes indicate the length of the message in big endian order.
	//
	// RFC4120 §7.2.2 (INFO / FULL): the length goes before the request in 4 octets.
	hb := binary.BigEndian.AppendUint32(make([]byte, 0, lengthHeaderLen+len(b)), uint32(len(b))) //nolint:gosec // G115: the length of a request.
	b = append(hb, b...)

	_, err := conn.Write(b)
	if err != nil {
		return r, fmt.Errorf("error sending to KDC (%s): %w", conn.RemoteAddr().String(), err)
	}

	sh := make([]byte, lengthHeaderLen)

	// Read in full: a short read would leave the remaining octets zero and the length silently wrong.
	_, err = io.ReadFull(conn, sh)
	if err != nil {
		return r, fmt.Errorf("error reading response size header: %w", err)
	}

	s := binary.BigEndian.Uint32(sh)

	// ASVS v5.0.0-2.2.1 (L1 / FULL): a length with the reserved bit set is refused.
	// RFC5021 §3 (INFO / FULL): a KDC only answers with the high bit set when the client has started with it, which
	// this one never does, so such an answer is refused.
	// RFC4120 §7.2.2 (MUST / FULL): a response with the high bit of the length set is refused.
	if s&tcpLengthReserved != 0 {
		return r, fmt.Errorf("KDC %s set the reserved high bit of the response length, which RFC 4120 section 7.2.2 requires to be zero", conn.RemoteAddr().String())
	}

	if s < 1 {
		return r, fmt.Errorf("no response data from KDC %s", conn.RemoteAddr().String())
	}

	// ASVS v5.0.0-1.4.2 (L2 / FULL): the length from the peer is limited before memory is allocated for it.
	if s > maxKDCReply {
		return r, fmt.Errorf("KDC %s declared a response of %d bytes, which exceeds the maximum of %d", conn.RemoteAddr().String(), s, maxKDCReply)
	}

	rb := make([]byte, s)

	_, err = io.ReadFull(conn, rb)
	if err != nil {
		return r, fmt.Errorf("error reading response: %w", err)
	}

	return rb, nil
}

// ASVS v5.0.0-9.1.1 (L1 / PARTIAL): RFC 4120 has no MAC for a KRB-ERROR, so anyone on the network can make a request
// fail. With FASTArmor the error of a login is only acted on if the KDC has protected it.
func checkForKRBError(b []byte) (rb []byte, err error) {
	var e messages.KRBError

	// RFC4120 §3.1 (INFO / NONE): an error has the time and names of the request, which show what it answers. They are
	// not compared, so an error for another request is accepted.
	if err = e.Unmarshal(b); err == nil {
		return b, e
	}

	return b, nil
}
