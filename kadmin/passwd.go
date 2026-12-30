// SPDX-FileCopyrightText: 2018 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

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
// ASVS v5.0.0-6.2.2 (L1 / FULL): users can change their own password with this.
// ASVS v5.0.0-6.2.1 (L1 / SCOPE): the length isn't checked here. Check it before this is called, or have the KDC do so
// with a policy.
// ASVS v5.0.0-6.2.4 (L1 / SCOPE): common passwords aren't refused here. Compare the password with a list of them first,
// or have the KDC do so.
// ASVS v5.0.0-6.2.12 (L2 / SCOPE): breached passwords aren't refused here. Compare the password with a list of them
// first, or have the KDC do so.
// ASVS v5.0.0-6.2.5 (L1 / FULL): there are no rules on the characters.
// ASVS v5.0.0-6.2.8 (L1 / FULL): the password is sent exactly as given.
// ASVS v5.0.0-6.2.9 (L2 / FULL): there is no maximum length, other than that of the message, which is 64 KiB.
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
// ASVS v5.0.0-6.2.1 (L1 / SCOPE): the length isn't checked here. Check it before this is called, or have the KDC do so
// with a policy.
// ASVS v5.0.0-6.2.4 (L1 / SCOPE): common passwords aren't refused here. Compare the password with a list of them first,
// or have the KDC do so.
// ASVS v5.0.0-6.2.12 (L2 / SCOPE): breached passwords aren't refused here. Compare the password with a list of them
// first, or have the KDC do so.
// ASVS v5.0.0-6.4.6 (L3 / NONE): the administrator chooses the new password and sends it, which RFC 3244 fixes.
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

	// ASVS v5.0.0-11.5.1 (L2 / FULL): every request has a new random key, so an earlier reply cannot be replayed for
	// it.
	// RFC3244 §2 (INFO / FULL): the authenticator has a new random subkey.
	// draft-ietf-cat-kerb-chg-password-02 §2 (INFO / FULL): the authenticator has a new random subkey.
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
	//
	// RFC4120 §3.5.1 (MUST / FULL): a change password request has both a timestamp and a sequence number.
	// RFC3244 §2 (INFO / FULL): the microseconds and the sequence number are those of the authenticator.
	kp := messages.EncKrbPrivPart{
		UserData:       userData,
		Timestamp:      auth.CTime,
		Usec:           auth.Cusec,
		SequenceNumber: auth.SeqNumber,
		// The address the request leaves from is not known here. RFC 4120 Section 8.1 has implementations "include
		// directional addresses in these messages when other address types are not available".
		//
		// RFC4120 §3.5.2 (MAY / FULL): the directional address type is used for the sender, and there is no recipient
		// address.
		// RFC4120 §7.1 (MUST / FULL): a directional address is only used as the address of the sender of a KRB_PRIV.
		// RFC4120 §7.1 (SHOULD / PARTIAL): it should only be used when the receiver is known to support it, which is
		// not known here.
		// RFC4120 §8.1 (SHOULD / FULL): a directional address is sent, as no other is available.
		// MS-KILE §3.1.5.6 (MUST / NONE): a directional address is sent, since RFC 4120 has it when no other is known.
		SAddress: types.DirectionalHostAddress(true),
	}
	kpriv := messages.NewKRBPriv(kp)

	// ASVS v5.0.0-11.3.3 (L2 / FULL): the new password is encrypted and its integrity is protected.
	// RFC3244 §2 (INFO / FULL): the KRB_PRIV is encrypted with the subkey.
	// draft-ietf-cat-kerb-chg-password-02 §2 (INFO / FULL): the KRB_PRIV is encrypted with the subkey.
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
