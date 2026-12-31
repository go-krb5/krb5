// SPDX-FileCopyrightText: 2018 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"errors"
	"fmt"

	"github.com/go-krb5/krb5/kadmin"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
)

// ChangePasswd changes the password of the client to the value provided.
//
// This uses the original Kerberos change password protocol, which asks the KDC to change the password of the principal
// the client authenticated as. It requires no administrative privilege. To set the password of another principal use
// SetPasswd.
//
// ASVS v5.0.0-6.2.2 (L1 / FULL): users can change their own password.
// ASVS v5.0.0-6.2.1 (L1 / SCOPE): the length isn't checked. Check it before this, or have a policy in the KDC.
// ASVS v5.0.0-6.2.4 (L1 / SCOPE): common passwords aren't refused. Compare it to a list of them before this, or have
// the KDC do so.
// ASVS v5.0.0-6.2.12 (L2 / SCOPE): breached passwords aren't refused. Look it up in a set of them before this.
// ASVS v5.0.0-7.4.3 (L2 / NONE): the sessions of this client are kept, and Kerberos has no way to end those of others.
func (cl *Client) ChangePasswd(newPasswd string) (bool, error) {
	// Destroy replaces the credentials, and a client that is destroyed during the change must not get the new password.
	creds := cl.Credentials

	// ASVS v5.0.0-6.2.3 (L1 / FULL): the current password or key is needed to get the ticket for the change.
	// ASVS v5.0.0-7.5.1 (L2 / FULL): that ticket is from a new login, and not from the session of the client.
	ASRep, err := cl.kpasswdASExchange()
	if err != nil {
		return false, err
	}

	msg, key, err := kadmin.ChangePasswdMsg(ASRep.CName, ASRep.CRealm, newPasswd, ASRep.Ticket, ASRep.DecryptedEncPart.Key)
	if err != nil {
		return false, err
	}

	if err = cl.exchangeWithKPasswd(msg, ASRep.CRealm, key); err != nil {
		return false, err
	}

	// ASVS v5.0.0-15.4.1 (L3 / NONE): the credentials are changed without a lock, while other goroutines can read them.
	creds.WithPassword(newPasswd)

	return true, nil
}

// SetPasswd sets the password of the principal named by targName in targRealm to the value provided. If targRealm is
// empty the client's own realm is used, unless the KDC logged the client in to another realm than it is configured with.
// That is an error, since the name could be that of someone else there.
//
// This uses the set password protocol defined by RFC 3244, which asks the KDC to set the target principal's password
// administratively. The client must be authorized to administer the target principal; on Active Directory that is the
// Reset Password extended right. A client changing its own password should use ChangePasswd instead, which needs no
// such privilege. The client's stored credentials are not updated by this call.
//
// ASVS v5.0.0-6.2.1 (L1 / SCOPE): the length isn't checked. Check it before this, or have a policy in the KDC.
// ASVS v5.0.0-6.2.4 (L1 / SCOPE): common passwords aren't refused. Compare it to a list of them before this, or have
// the KDC do so.
// ASVS v5.0.0-6.2.12 (L2 / SCOPE): breached passwords aren't refused. Look it up in a set of them before this.
// ASVS v5.0.0-6.4.6 (L3 / NONE): the administrator chooses the new password, as RFC 3244 has them send it.
func (cl *Client) SetPasswd(targName types.PrincipalName, targRealm, newPasswd string) (bool, error) {
	ASRep, err := cl.kpasswdASExchange()
	if err != nil {
		return false, err
	}

	if targRealm == "" {
		// RFC 3244 Section 2 has this as optional, without saying what it then is.
		//
		// ASVS v5.0.0-6.8.1 (L2 / FULL): the password of the same name in another realm can't be set by accident.
		if targRealm = cl.Credentials.Domain(); targRealm != ASRep.CRealm {
			return false, fmt.Errorf("the realm of the target has to be given, since the client is configured with the realm %s and the KDC logged it in to %s", targRealm, ASRep.CRealm)
		}
	}

	msg, key, err := kadmin.SetPasswdMsg(ASRep.CName, ASRep.CRealm, targName, targRealm, newPasswd, ASRep.Ticket, ASRep.DecryptedEncPart.Key)
	if err != nil {
		return false, err
	}

	if err = cl.exchangeWithKPasswd(msg, ASRep.CRealm, key); err != nil {
		return false, err
	}

	return true, nil
}

func (cl *Client) kpasswdASExchange() (messages.ASRep, error) {
	ASReq, err := messages.NewASReqForChgPasswd(cl.Credentials.Domain(), cl.Config, cl.Credentials.CName())
	if err != nil {
		return messages.ASRep{}, err
	}

	return cl.ASExchange(cl.Credentials.Domain(), ASReq, 0)
}

func (cl *Client) exchangeWithKPasswd(msg kadmin.Request, realm string, key types.EncryptionKey) error {
	r, err := cl.sendToKPasswd(msg, realm)
	if err != nil {
		return err
	}

	// ASVS v5.0.0-9.1.1 (L1 / FULL): the result is only used if it is protected with the key of this request.
	err = r.Decrypt(key)
	if err != nil {
		return err
	}

	// ASVS v5.0.0-16.5.3 (L2 / FULL): every result other than success is an error.
	// RFC3244 §2 (INFO / FULL): every result other than 0 is a failure, and its text is in the error.
	// draft-ietf-cat-kerb-chg-password-02 §3 (INFO / FULL): every result other than 0 is a failure, and its text is in
	// the error.
	if r.ResultCode != KRB5_KPASSWD_SUCCESS {
		return fmt.Errorf("error response from kadmin: code: %d; result: %s; krberror: %w", r.ResultCode, r.Result, r.KRBError)
	}

	return nil
}

func (cl *Client) sendToKPasswd(msg kadmin.Request, realm string) (r kadmin.Reply, err error) {
	b, err := msg.Marshal()
	if err != nil {
		return r, err
	}

	rb, err := cl.dialSendKPasswd(func(tcp bool) (int, map[int]string, error) {
		return cl.Config.GetKpasswdServers(realm, tcp)
	}, b)
	if err != nil {
		return r, err
	}

	err = r.Unmarshal(rb)

	return r, err
}

func (cl *Client) dialSendKPasswd(servers func(tcp bool) (int, map[int]string, error), b []byte) ([]byte, error) {
	limit := cl.Config.LibDefaults.UDPPreferenceLimit

	send := func(tcp bool) ([]byte, error) {
		_, kps, err := servers(tcp)
		if err != nil {
			return nil, err
		}

		if tcp {
			return dialSendTCP(cl.settings.dialer, kps, b)
		}

		return dialSendUDP(cl.settings.dialer, kps, b)
	}

	tcpFirst := len(b) > limit

	// RFC3244 §2 (INFO / FULL): UDP and TCP are supported.
	// draft-ietf-cat-kerb-chg-password-02 §1 (INFO / FULL): UDP and TCP are supported.
	rb, err := send(tcpFirst)
	if err == nil || limit == 1 {
		return rb, err
	}

	// RFC4120 §3.2.2 (MUST / NONE): a new authenticator has to be generated for each retry. The same request is sent to
	// the next server and over the other transport, so a server that got the first copy can refuse the second as a
	// replay.
	// draft-ietf-cat-kerb-chg-password-02 §4 (INFO / NONE): the client should make a new authenticator and encrypt the
	// request again when there was no answer. The same message is sent to the next server and with the other transport.
	rb, errSecond := send(!tcpFirst)
	if errSecond != nil {
		return nil, errors.Join(err, errSecond)
	}

	return rb, nil
}
