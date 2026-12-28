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

// Kpasswd server response codes.
const (
	KRB5_KPASSWD_SUCCESS             = 0
	KRB5_KPASSWD_MALFORMED           = 1
	KRB5_KPASSWD_HARDERROR           = 2
	KRB5_KPASSWD_AUTHERROR           = 3
	KRB5_KPASSWD_SOFTERROR           = 4
	KRB5_KPASSWD_ACCESSDENIED        = 5
	KRB5_KPASSWD_BAD_VERSION         = 6
	KRB5_KPASSWD_INITIAL_FLAG_NEEDED = 7
)

// ChangePasswd changes the password of the client to the value provided.
//
// This uses the original Kerberos change password protocol, which asks the KDC to change the password of the principal
// the client authenticated as. It requires no administrative privilege. To set the password of another principal use
// SetPasswd.
//
// ASVS v5.0.0-6.2.2: Users can change their password.
//
// MISS ASVS v5.0.0-6.2.1, v5.0.0-6.2.4, v5.0.0-6.2.12: A new password should be at least 8 characters long and be
// checked against common and breached passwords. These are left to the policy of the KDC and the application.
//
// MISS ASVS v5.0.0-7.4.3: There should be an option to end other sessions when a password is changed. The sessions of
// this client are kept, and Kerberos has none for those of others.
func (cl *Client) ChangePasswd(newPasswd string) (bool, error) {
	// ASVS v5.0.0-6.2.3, v5.0.0-7.5.1: The user is authenticated again with the current password or key before it is
	// changed.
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

	// MISS ASVS v5.0.0-15.4.1: Shared state should be synchronized. The credentials are changed without a lock while
	// other goroutines can read them.
	cl.Credentials.WithPassword(newPasswd)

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
// MISS ASVS v5.0.0-6.2.1, v5.0.0-6.2.4, v5.0.0-6.2.12: A new password should be at least 8 characters long and be
// checked against common and breached passwords. These are left to the policy of the KDC and the application.
//
// UNAVOIDABLE MISS ASVS v5.0.0-6.4.6: An administrator should be able to start a reset but not to choose the password.
// RFC 3244 has the administrator send the new password.
func (cl *Client) SetPasswd(targName types.PrincipalName, targRealm, newPasswd string) (bool, error) {
	ASRep, err := cl.kpasswdASExchange()
	if err != nil {
		return false, err
	}

	if targRealm == "" {
		// RFC 3244 Section 2 has this as optional, without saying what it then is.
		//
		// ASVS v5.0.0-6.8.1: A user is identified with its realm, so that the password of the same name in another
		// realm is not set.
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

// kpasswdASExchange obtains an initial ticket for the kadmin/changepw service.
func (cl *Client) kpasswdASExchange() (messages.ASRep, error) {
	ASReq, err := messages.NewASReqForChgPasswd(cl.Credentials.Domain(), cl.Config, cl.Credentials.CName())
	if err != nil {
		return messages.ASRep{}, err
	}

	return cl.ASExchange(cl.Credentials.Domain(), ASReq, 0)
}

// exchangeWithKPasswd sends the request to the kpasswd server of the realm and checks the result code of the reply, which is
// decrypted with key.
func (cl *Client) exchangeWithKPasswd(msg kadmin.Request, realm string, key types.EncryptionKey) error {
	r, err := cl.sendToKPasswd(msg, realm)
	if err != nil {
		return err
	}

	// ASVS v5.0.0-9.1.1: The result is only accepted when it is protected with the key of this request.
	err = r.Decrypt(key)
	if err != nil {
		return err
	}

	// ASVS v5.0.0-16.5.3: Every result other than success is an error.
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

// dialSendKPasswd sends a request over the transport that udp_preference_limit prefers and then over the other, as
// sendToKDC does for a KDC. RFC 3244 Section 2 has the service on both, but the kpasswdd of Heimdal only listens on UDP.
// The servers are looked up for each, since DNS lists them separately.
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

	rb, err := send(tcpFirst)
	if err == nil || limit == 1 {
		return rb, err
	}

	rb, errSecond := send(!tcpFirst)
	if errSecond != nil {
		return nil, errors.Join(err, errSecond)
	}

	return rb, nil
}
