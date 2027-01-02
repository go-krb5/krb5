// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"slices"

	"github.com/go-krb5/krb5/asn1tools"
	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/iana/errorcode"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/iana/patype"
	"github.com/go-krb5/krb5/internal/cms"
	"github.com/go-krb5/krb5/internal/pkinit"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
)

var defaultPKINITGroups = []PKINITGroup{PKINITGroupMODP2048, PKINITGroupP256, PKINITGroupP384, PKINITGroupP521, PKINITGroupMODP4096}

type pkinitState struct {
	// The last request, or nil if it had no PA-PK-AS-REQ.
	request *pkinit.Request

	// The key of the reply, before FAST strengthens it.
	replyKey types.EncryptionKey

	// The group that the KDC has asked for, or zero.
	group PKINITGroup

	// Whether the KDC has refused a request for its use of SHA-1.
	checksum2 bool

	// Whether even the first request has a PA-PK-AS-REQ.
	insisted bool
}

func (p *pkinitState) insist() bool {
	first := !p.insisted && p.request == nil
	p.insisted = true

	return first
}

func (c *asConversation) addPKINIT(req *messages.ASReq) error {
	c.pkinit.request = nil

	// The first request has no signature, in order to get a freshness token.
	if c.krberr == nil && !c.pkinit.insisted && !c.cl.settings.AssumePreAuthentication() {
		// MS-PKCA §3.1.5 (SHOULD / FULL): freshness tokens are supported.
		// RFC8070 §2.1 (INFO / FULL): an empty PA_AS_FRESHNESS asks for a token.
		req.PAData = append(req.PAData, types.PAData{PADataType: patype.PA_AS_FRESHNESS})

		return nil
	}

	body, err := req.ReqBody.Marshal()
	if err != nil {
		return err
	}

	group := c.pkinit.group
	if group == 0 {
		group = c.cl.pkinitGroups()[0]
	}

	// RFC8070 §7 (SHOULD / PARTIAL): a token is only used in the conversation that it was given for. There it is used again
	// when the KDC asks for another group.
	var token []byte

	if c.krberr != nil {
		token = freshnessToken(*c.krberr)
	}

	// RFC8062 §4.1.1 (MUST / FULL): an anonymous client uses Diffie-Hellman too, without a signature and certificates.
	var signer *cms.Signer

	if !c.cl.anonymous {
		key, certificates := c.cl.Credentials.Certificate()
		signer = &cms.Signer{Key: key, Certificates: certificates}
	}

	// MS-PKCA §2.2.3 (SHOULD / PARTIAL): PAChecksum2 is sent if the KDC has given a token, so that it knows such fields, or has
	// refused SHA-1. It is not always sent, as Heimdal then misses the public key, which comes after it.
	checksum2 := c.pkinit.checksum2 || token != nil

	request, pa, err := pkinit.NewRequest(signer, group, body, req.ReqBody.Nonce, token, checksum2)
	if err != nil {
		return err
	}

	req.PAData = append(req.PAData, pa)
	c.pkinit.request = request

	return c.addCookie(req)
}

func (cl *Client) pkinitGroups() []PKINITGroup {
	if len(cl.settings.pkinitGroups) == 0 {
		return defaultPKINITGroups
	}

	return cl.settings.pkinitGroups
}

// MS-PKCA §3.1.5.1 (INFO / PARTIAL): only PA-PK-AS-REP is processed. That of the earlier draft is ignored.
func (c *asConversation) setReplyKey(rep *messages.ASRep, asReq messages.ASReq, sent []byte) error {
	i := slices.IndexFunc(rep.PAData, func(pa types.PAData) bool { return pa.PADataType == patype.PA_PK_AS_REP })
	if c.pkinit.request == nil || i < 0 {
		// The KDC doesn't always need pre-authentication, and then encrypts the reply with a password that isn't known here.
		return errWithoutPKINIT
	}

	// ASVS v5.0.0-9.1.2 (L1 / FULL): only an encryption type that was asked for is accepted.
	if !slices.Contains(asReq.ReqBody.EType, rep.EncPart.EType) {
		return fmt.Errorf("the reply is encrypted with encryption type %d, which was not asked for", rep.EncPart.EType)
	}

	key, err := c.pkinit.request.ReplyKey(c.cl.settings.pkinit, pkinit.Reply{
		PAData: rep.PAData[i].PADataValue, EType: rep.EncPart.EType, ASReq: sent,
		Realm: asReq.ReqBody.Realm, CName: asReq.ReqBody.CName, SName: asReq.ReqBody.SName,
	})
	if err != nil {
		return err
	}

	rep.SetReplyKey(key)
	c.pkinit.replyKey = key

	return nil
}

// Verifies that the KDC and the client have both contributed to the session key, so that nobody between the two can have the
// same one with each.
func (c *asConversation) verifyContribution(rep messages.ASRep) error {
	if !c.cl.usesPKINIT() {
		return nil
	}

	i := slices.IndexFunc(rep.PAData, func(pa types.PAData) bool { return pa.PADataType == patype.PA_PKINIT_KX })
	if i < 0 {
		// RFC8062 §7 (MUST / FULL): anonymous PKINIT without PA_PKINIT_KX is refused. If it is there, the session key has to be
		// the combination of the two keys, for a client with a certificate as well.
		if c.cl.anonymous {
			return errors.New("AS Exchange Error: the KDC did not prove that the session key is from this key exchange")
		}

		return nil
	}

	var (
		ed           types.EncryptedData
		contribution types.EncryptionKey
	)

	if err := ed.Unmarshal(rep.PAData[i].PADataValue); err != nil {
		return fmt.Errorf("AS Exchange Error: error reading the contribution of the KDC to the session key: %w", err)
	}

	b, err := crypto.DecryptEncPart(ed, c.pkinit.replyKey, keyusage.KEY_USAGE_PA_PKINIT_KX)
	if err != nil {
		return fmt.Errorf("AS Exchange Error: error decrypting the contribution of the KDC to the session key: %w", err)
	}

	if err = contribution.Unmarshal(b); err != nil {
		return fmt.Errorf("AS Exchange Error: error reading the contribution of the KDC to the session key: %w", err)
	}

	key, err := crypto.CombineKeys(contribution, c.pkinit.replyKey, "PKINIT", "KEYEXCHANGE")
	if err != nil {
		return fmt.Errorf("AS Exchange Error: %w", err)
	}

	// ASVS v5.0.0-11.2.4 (L3 / FULL): the keys are compared in constant time.
	if session := rep.DecryptedEncPart.Key; key.KeyType != session.KeyType || subtle.ConstantTimeCompare(key.KeyValue, session.KeyValue) != 1 {
		return errors.New("AS Exchange Error: the session key is not from this key exchange")
	}

	return nil
}

// Says whether to send another request after the error.
func (c *asConversation) nextPKINIT(e messages.KRBError) bool {
	switch e.ErrorCode {
	case errorcode.KDC_ERR_PREAUTH_REQUIRED, errorcode.KDC_ERR_PREAUTH_FAILED:
		// The certificate was refused, unless the KDC only wants its token in the request.
		if c.krberr != nil || c.pkinit.request != nil && freshnessToken(e) == nil {
			return false
		}

		c.krberr = &e

		return true
	case errorcode.KDC_ERR_PREAUTH_EXPIRED:
		if c.restarted {
			return false
		}

		c.restarted = true

		// RFC8070 §2.5 (SHOULD / FULL): the request is sent again with the new token, once. Without one the conversation
		// starts again.
		c.krberr = nil
		if freshnessToken(e) != nil {
			c.krberr = &e
		}

		return true
	case errorcode.KDC_ERR_DH_KEY_PARAMETERS_NOT_ACCEPTED:
		if c.pkinit.group != 0 {
			return false
		}

		group, ok := pkinit.SelectGroup(dhParameters(e), c.cl.pkinitGroups()[1:])
		if !ok {
			return false
		}

		c.pkinit.group, c.pkinit.insisted = group, true
		c.keepToken(e)

		return true
	case errorcode.KDC_ERR_PA_CHECKSUM_MUST_BE_INCLUDED, errorcode.KDC_ERR_DIGEST_IN_SIGNED_DATA_NOT_ACCEPTED:
		return c.addChecksum2(e)
	default:
		// RFC4556 §3.2.2 (SHOULD / FULL): a certificate that was refused is not sent again, as there is no other.
		// RFC8636 §4 (MAY / PARTIAL): the error is returned to the application, without the algorithms that the KDC lists.
		// RFC8636 §5 (MAY / PARTIAL): the error is returned to the application, without the algorithms that the KDC lists.
		return false
	}
}

// The signature is never made with SHA-1, so only paChecksum can be what the KDC refused. The request is sent again once.
func (c *asConversation) addChecksum2(e messages.KRBError) bool {
	if c.pkinit.request == nil || c.pkinit.checksum2 || c.krberr != nil && freshnessToken(*c.krberr) != nil {
		return false
	}

	c.pkinit.checksum2, c.pkinit.insisted = true, true
	c.keepToken(e)

	return true
}

// Has the next request answer this error, but with the token of the one before.
func (c *asConversation) keepToken(e messages.KRBError) {
	var pas types.PADataSequence

	if pas.Unmarshal(e.EData) != nil {
		return
	}

	if c.krberr != nil && freshnessToken(e) == nil {
		pas = append(pas, types.PAData{PADataType: patype.PA_AS_FRESHNESS, PADataValue: freshnessToken(*c.krberr)})
	}

	if b, err := asn1tools.Marshal(pas); err == nil {
		e.EData = b
		c.krberr = &e
	}
}

func freshnessToken(e messages.KRBError) []byte {
	var pas types.PADataSequence

	if pas.Unmarshal(e.EData) != nil {
		return nil
	}

	for _, pa := range pas {
		if pa.PADataType == patype.PA_AS_FRESHNESS && len(pa.PADataValue) > 0 {
			return pa.PADataValue
		}
	}

	return nil
}

// The parameters are typed data, but padata inside of FAST: https://www.rfc-editor.org/rfc/rfc6113#section-5.4.4
func dhParameters(e messages.KRBError) []byte {
	var (
		typed types.TypedDataSequence
		pas   types.PADataSequence
	)

	if typed.Unmarshal(e.EData) == nil {
		for _, d := range typed {
			if d.DataType == patype.TD_DH_PARAMETERS {
				return d.DataValue
			}
		}
	}

	if pas.Unmarshal(e.EData) == nil {
		for _, pa := range pas {
			if pa.PADataType == patype.TD_DH_PARAMETERS {
				return pa.PADataValue
			}
		}
	}

	return nil
}
