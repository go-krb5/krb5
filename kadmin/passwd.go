// SPDX-FileCopyrightText: 2018 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package kadmin provides Kerberos administration capabilities.
package kadmin

import (
	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/krberror"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
)

// ChangePasswdMsg generates a change password request for the principal the ticket was issued to and also returns the
// key needed to decrypt the reply.
//
// This is the original Kerberos change password protocol, in which the KDC changes the password of the principal named
// in the ticket. It requires nothing of the requestor beyond an initial ticket, so it is the operation to use for a
// principal changing its own password. To set another principal's password use SetPasswdMsg.
//
// ASVS v5.0.0-6.2.2: Users can change their password.
//
// MISS ASVS v5.0.0-6.2.1, v5.0.0-6.2.4, v5.0.0-6.2.12: A new password should be at least 8 characters long and be
// checked against common and breached passwords. It is sent as given, which leaves these to the policy of the KDC and
// the application.
//
// ASVS v5.0.0-6.2.5, v5.0.0-6.2.8, v5.0.0-6.2.9: The new password is sent exactly as given, without rules on its
// composition or maximum length.
func ChangePasswdMsg(cname types.PrincipalName, realm, password string, tkt messages.Ticket, sessionKey types.EncryptionKey) (r Request, k types.EncryptionKey, err error) {
	return newRequest(VersionChangePassword, cname, realm, []byte(password), tkt, sessionKey)
}

// SetPasswdMsg generates a set password request for the principal named by targname and targrealm and also returns the
// key needed to decrypt the reply.
//
// This is the set password protocol defined by RFC 3244, in which the KDC sets the password of the target principal
// administratively. The requestor must be authorized to administer the target principal; on Active Directory that is
// the Reset Password extended right. A principal changing its own password should use ChangePasswdMsg instead.
//
// MISS ASVS v5.0.0-6.2.1, v5.0.0-6.2.4, v5.0.0-6.2.12: A new password should be at least 8 characters long and be
// checked against common and breached passwords. It is sent as given, which leaves these to the policy of the KDC and
// the application.
//
// UNAVOIDABLE MISS ASVS v5.0.0-6.4.6: An administrator should be able to start a reset but not to choose the password.
// RFC 3244 has the administrator send the new password.
func SetPasswdMsg(cname types.PrincipalName, realm string, targname types.PrincipalName, targrealm, password string, tkt messages.Ticket, sessionKey types.EncryptionKey) (r Request, k types.EncryptionKey, err error) {
	chgpasswd := ChangePasswdData{
		NewPasswd: []byte(password),
		TargName:  targname,
		TargRealm: targrealm,
	}

	userData, err := chgpasswd.Marshal()
	if err != nil {
		err = krberror.Errorf(err, krberror.KRBMsgError, "error marshaling change passwd data")

		return
	}

	return newRequest(VersionSetPassword, cname, realm, userData, tkt, sessionKey)
}

// newRequest builds a kpasswd request of the given protocol version carrying userData in its KRB_PRIV and returns the
// subkey the reply will be encrypted with.
func newRequest(version uint16, cname types.PrincipalName, realm string, userData []byte, tkt messages.Ticket, sessionKey types.EncryptionKey) (r Request, k types.EncryptionKey, err error) {
	// Generate authenticator.
	auth, err := types.NewAuthenticator(realm, cname)
	if err != nil {
		err = krberror.Errorf(err, krberror.KRBMsgError, "error generating new authenticator")

		return
	}

	etype, err := crypto.GetEType(sessionKey.KeyType)
	if err != nil {
		err = krberror.Errorf(err, krberror.KRBMsgError, "error generating subkey etype")

		return
	}

	// ASVS v5.0.0-7.2.4, v5.0.0-11.5.1: Each request has a new random key, so that an earlier reply cannot be replayed
	// for it.
	err = auth.GenerateSeqNumberAndSubKey(etype.GetETypeID(), etype.GetKeyByteSize())
	if err != nil {
		err = krberror.Errorf(err, krberror.KRBMsgError, "error generating subkey")

		return
	}

	k = auth.SubKey

	// Generate AP_REQ.
	APreq, err := messages.NewAPReq(tkt, sessionKey, auth)
	if err != nil {
		return r, k, err
	}

	// Form the KRBPriv encpart data.
	kp := messages.EncKrbPrivPart{
		UserData:       userData,
		Timestamp:      auth.CTime,
		Usec:           auth.Cusec,
		SequenceNumber: auth.SeqNumber,
		// The address the request leaves from is not known here. RFC 4120 Section 8.1 has implementations "include
		// directional addresses in these messages when other address types are not available".
		SAddress: types.DirectionalHostAddress(true),
	}
	kpriv := messages.NewKRBPriv(kp)

	// ASVS v5.0.0-11.3.3, v5.0.0-14.2.1: The new password is only sent encrypted and with its integrity protected.
	err = kpriv.EncryptEncPart(k)
	if err != nil {
		err = krberror.Errorf(err, krberror.EncryptingError, "error encrypting kpasswd request data")

		return
	}

	r = Request{
		Version: version,
		APREQ:   APreq,
		KRBPriv: kpriv,
	}

	return
}
