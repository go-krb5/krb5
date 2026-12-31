// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/config"
	"github.com/go-krb5/krb5/iana"
	"github.com/go-krb5/krb5/iana/errorcode"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/iana/msgtype"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
)

func TestDestroyShouldNotBlockOnARenewalThatWasCancelledBefore(t *testing.T) {
	t.Parallel()

	cl := delegationClient(t, nil, true)

	s, ok := cl.sessions.get(s4uRealm)
	require.True(t, ok)

	cl.enableAutoSessionRenewal(s)

	done := make(chan struct{})

	go func() {
		defer close(done)

		for range 4 {
			s.destroy()
		}

		cl.Destroy()
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the session blocks when it is destroyed")
	}
}

func TestDestroyShouldEndWhatIsInProgress(t *testing.T) {
	t.Parallel()

	const spn = "HTTP/host.unplaced.example"

	testCases := []struct {
		name     string
		have     []delegationHop
		request  func(cl *Client, s *session) error
		expected error
	}{
		{name: "Renewal", request: func(cl *Client, s *session) error {
			return cl.renewTGT(s)
		}},
		{name: "ServiceTicket", request: func(cl *Client, _ *session) error {
			_, _, err := cl.GetServiceTicket(spn)

			return err
		}},
		{name: "Referral", have: []delegationHop{{"HUB.EXAMPLE", true}}, request: func(cl *Client, _ *session) error {
			_, _, err := cl.GetServiceTicket(spn)

			return err
		}, expected: ErrDestroyed},
		{name: "CrossRealmTicket", have: []delegationHop{{"OTHER.EXAMPLE", true}}, request: func(cl *Client, _ *session) error {
			_, _, err := cl.GetServiceTicket("HTTP/host.other.example")

			return err
		}, expected: ErrDestroyed},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			asked, release := make(chan struct{}, 8), make(chan struct{})
			answer := delegationAnswer(t, tc.have, true)

			kdc := newS4UKDC(t, func(n int, req messages.TGSReq) []byte {
				asked <- struct{}{}

				<-release

				return answer(n, req)
			})

			cl := s4uClient(t, kdc.addr)
			for _, realm := range []string{"HUB.EXAMPLE", "OTHER.EXAMPLE"} {
				cl.Config.Realms = append(cl.Config.Realms, config.Realm{Realm: realm, KDC: []string{kdc.addr}})
			}

			s, ok := cl.sessions.get(s4uRealm)
			require.True(t, ok)

			errs := make(chan error, 1)

			go func() { errs <- tc.request(cl, s) }()

			<-asked
			cl.Destroy()
			close(release)

			assert.ErrorIs(t, <-errs, tc.expected)
			assert.False(t, s.valid())
			assert.Empty(t, cl.sessions.Entries)
			assert.Empty(t, cl.cache.Entries)
		})
	}
}

func TestDestroyShouldEndALoginInProgress(t *testing.T) {
	t.Parallel()

	cl := delegationClient(t, nil, true)
	epoch := cl.sessions.current()

	cl.Destroy()

	now := time.Now().UTC()
	err := cl.addHomeSession(s4uRealm, messages.Ticket{}, messages.EncKDCRepPart{AuthTime: now, EndTime: now.Add(time.Hour)}, epoch)
	require.ErrorIs(t, err, ErrDestroyed)
	assert.Empty(t, cl.sessions.Entries)
}

func TestLoginShouldReportThatTheClientWasDestroyed(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name string
		have func(req messages.ASReq) []byte
	}{
		{name: "Reply", have: func(req messages.ASReq) []byte { return asRepReply(t, req, "") }},
		{name: "Error", have: func(messages.ASReq) []byte { return krbErrorReply(t, errorcode.KDC_ERR_CLIENT_REVOKED, nil) }},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			asked, release := make(chan struct{}, 8), make(chan struct{})

			kdc := newASKDC(t, func(_ int, req messages.ASReq) []byte {
				asked <- struct{}{}

				<-release

				return tc.have(req)
			})
			cl := asClient(t, kdc.addr)
			errs := make(chan error, 1)

			go func() { errs <- cl.Login() }()

			<-asked
			cl.Destroy()
			close(release)

			assert.ErrorIs(t, <-errs, ErrDestroyed)
			assert.Empty(t, cl.sessions.Entries)
		})
	}
}

func TestChangePasswdShouldNotGiveADestroyedClientThePassword(t *testing.T) {
	t.Parallel()

	kdc := newASKDC(t, func(_ int, req messages.ASReq) []byte { return asRepReply(t, req, "") })
	asked, release := make(chan struct{}, 1), make(chan struct{})

	cl := asClient(t, kdc.addr)
	cl.Config.Realms[0].KPasswdServer = []string{newKPasswdServer(t, asked, release)}

	errs := make(chan error, 1)

	go func() {
		_, err := cl.ChangePasswd("the new password")
		errs <- err
	}()

	<-asked
	cl.Destroy()
	close(release)

	require.NoError(t, <-errs)
	assert.False(t, cl.Credentials.HasPassword())
}

func TestDestroyShouldEndTheSessionsAndTheCacheAtOnce(t *testing.T) {
	t.Parallel()

	cl := asClient(t, "")
	done := make(chan struct{})

	go func() {
		defer close(done)

		for range 20000 {
			cl.sessions.end(cl.cache)
		}
	}()

	for running := true; running; {
		select {
		case <-done:
			running = false
		default:
		}

		o := cl.origin()
		require.Equal(t, o.sessions, o.cache)
	}
}

func TestARenewalShouldNotReplaceANewerSession(t *testing.T) {
	t.Parallel()

	cl := delegationClient(t, nil, true)

	old, ok := cl.sessions.get(s4uRealm)
	require.True(t, ok)

	newer := &session{realm: s4uRealm}
	require.NoError(t, cl.sessions.add(newer, cl.sessions.current()))
	require.NoError(t, cl.renewTGT(old))

	actual, ok := cl.sessions.get(s4uRealm)
	require.True(t, ok)
	assert.Same(t, newer, actual)
}

func newKPasswdServer(t *testing.T, asked chan<- struct{}, release <-chan struct{}) string {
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

		b := make([]byte, 4)
		if _, err = io.ReadFull(c, b); !assert.NoError(t, err) {
			return
		}

		b = make([]byte, binary.BigEndian.Uint32(b))
		if _, err = io.ReadFull(c, b); !assert.NoError(t, err) {
			return
		}

		asked <- struct{}{}

		<-release

		_, _ = c.Write(framed(kpasswdSuccess(t, b)))
	}()

	return ln.Addr().String()
}

func kpasswdSuccess(t *testing.T, request []byte) []byte {
	t.Helper()

	var req messages.APReq

	assert.NoError(t, req.Unmarshal(request[6:6+binary.BigEndian.Uint16(request[4:6])]))
	assert.NoError(t, req.DecryptAuthenticator(types.EncryptionKey{KeyType: etypeID.AES256_CTS_HMAC_SHA1_96, KeyValue: make([]byte, 32)}))

	rep := messages.APRep{PVNO: iana.PVNO, MsgType: msgtype.KRB_AP_REP, EncPart: types.EncryptedData{EType: etypeID.AES256_CTS_HMAC_SHA1_96, Cipher: []byte("not read")}}

	ap, err := rep.Marshal()
	assert.NoError(t, err)

	priv := messages.NewKRBPriv(messages.EncKrbPrivPart{UserData: []byte{0, 0}, Timestamp: time.Now().UTC(), SAddress: types.HostAddressFromNetIP(net.IPv4(127, 0, 0, 1))})
	assert.NoError(t, priv.EncryptEncPart(req.Authenticator.SubKey))

	p, err := priv.Marshal()
	assert.NoError(t, err)

	b := binary.BigEndian.AppendUint16(nil, uint16(6+len(ap)+len(p)))
	b = binary.BigEndian.AppendUint16(b, 1)
	b = binary.BigEndian.AppendUint16(b, uint16(len(ap)))

	return append(append(b, ap...), p...)
}
