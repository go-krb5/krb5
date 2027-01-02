// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"slices"

	"github.com/go-krb5/krb5/asn1tools"
	"github.com/go-krb5/krb5/config"
	"github.com/go-krb5/krb5/iana/errorcode"
	"github.com/go-krb5/krb5/iana/patype"
	"github.com/go-krb5/krb5/internal/spake"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
)

type spakeState struct {
	// The groups that the client can use, or none without SPAKE.
	groups []spake.Group

	// The last message with the groups, which the challenge of the KDC answers, or nil if the last request had none.
	support []byte

	// The key of the reply to the last request, or nil if it had no response.
	replyKey *types.EncryptionKey

	// Whether the realm rules out the encrypted timestamp.
	withoutTimestamp bool
}

func (s *spakeState) enabled() bool { return len(s.groups) > 0 }

func (cl *Client) newSPAKEState(realm string) spakeState {
	return spakeState{
		groups: spake.Groups(cl.Config.LibDefaults.SPAKEPreauthGroups),
		// The setting of the realm that the client has started with is kept when it is referred to another one.
		withoutTimestamp: slices.ContainsFunc(cl.Config.Realms, func(r config.Realm) bool {
			return r.DisableEncryptedTimestamp && (r.Realm == realm || r.Realm == cl.Credentials.Domain())
		}),
	}
}

// Returns the padata of SPAKE for the request, and whether SPAKE is used at all.
func (c *asConversation) useSPAKE(req *messages.ASReq) (types.PAData, bool, error) {
	answered := c.spake.support
	c.spake.support, c.spake.replyKey = nil, nil

	if !c.spake.enabled() {
		return types.PAData{}, false, nil
	}

	if c.krberr == nil {
		// RFC9588 §4.6 (MAY / FULL): the first pass is skipped if the KDC has offered SPAKE before, so that a later
		// login doesn't start with an encrypted timestamp.
		if !c.cl.settings.preAuthSPAKE.Load() && !c.spake.withoutTimestamp {
			return types.PAData{}, false, nil
		}

		return c.sendSPAKESupport()
	}

	value, ok := spakeValue(*c.krberr)
	if !ok {
		return types.PAData{}, false, nil
	}

	if len(value) == 0 {
		return c.sendSPAKESupport()
	}

	challenge, err := spake.ParseChallenge(value)
	if err != nil {
		return types.PAData{}, false, err
	}

	if !slices.Contains(c.spake.groups, challenge.Group) {
		// RFC9588 §4.6 (MUST / FULL): a challenge that the KDC has sent first, for a group that the client doesn't
		// have, is answered with the groups of the client, and is not in the transcript.
		if answered == nil {
			return c.sendSPAKESupport()
		}

		c.spake.groups = nil
		c.cl.settings.preAuthSPAKE.Store(false)

		return types.PAData{}, false, nil
	}

	key, _, err := c.preAuthKey()
	if err != nil {
		return types.PAData{}, false, err
	}

	body, err := req.ReqBody.Marshal()
	if err != nil {
		return types.PAData{}, false, err
	}

	// RFC9588 §4.6 (MUST / FULL): a challenge in the first error is answered directly.
	// ASVS v5.0.0-6.3.1 (L1 / PARTIAL): whoever records the login, or pretends to be the KDC, can't guess the password
	// offline with it.
	b, replyKey, err := challenge.Respond(key, answered, body)
	if err != nil {
		return types.PAData{}, false, err
	}

	c.spake.replyKey = &replyKey

	return types.PAData{PADataType: patype.PA_SPAKE, PADataValue: b}, true, nil
}

func (c *asConversation) sendSPAKESupport() (types.PAData, bool, error) {
	b, err := spake.NewSupport(c.spake.groups)
	if err != nil {
		return types.PAData{}, false, err
	}

	c.spake.support = b

	return types.PAData{PADataType: patype.PA_SPAKE, PADataValue: b}, true, nil
}

// Takes note of whether the KDC offers SPAKE, and of whether it has refused the groups that the first request had.
func (c *asConversation) answerSPAKEGuess(e messages.KRBError) {
	if c.spake.support != nil && e.ErrorCode == errorcode.KDC_ERR_PREAUTH_FAILED {
		c.spake.groups = nil
	}

	_, offered := spakeValue(e)
	c.cl.settings.preAuthSPAKE.Store(offered && c.spake.enabled())

	c.spake.support = nil
}

// Says whether to send another request, without SPAKE. It is only sent if the KDC has refused the groups, as the key
// was not used yet then.
//
// RFC9588 §10.5 (SHOULD / FULL): nothing else is tried after the KDC has refused the response.
// RFC9588 §4.6 (MUST / FULL): the client goes on with another mechanism after KDC_ERR_PREAUTH_FAILED, if the KDC can't
// continue with SPAKE.
func (c *asConversation) withoutSPAKE(e messages.KRBError) bool {
	if c.spake.support == nil {
		return false
	}

	c.spake.groups, c.spake.support = nil, nil
	c.cl.settings.preAuthSPAKE.Store(false)

	c.keepKeyHints(e)

	return true
}

// Says whether to answer the error, which has to have the challenge for the groups of the last request.
func (c *asConversation) nextSPAKE(e messages.KRBError) bool {
	if value, _ := spakeValue(e); c.spake.support == nil || len(value) == 0 {
		return false
	}

	c.keepKeyHints(e)

	return true
}

// Has the next request answer this error, but with the key of the one before if this one doesn't say which. The KDC
// only repeats that after a first request with SPAKE: https://www.rfc-editor.org/rfc/rfc9588#section-4.6
func (c *asConversation) keepKeyHints(e messages.KRBError) {
	var pas, before types.PADataSequence

	if c.krberr != nil && !hasKeyHint(e) && before.Unmarshal(c.krberr.EData) == nil {
		if len(e.EData) > 0 && pas.Unmarshal(e.EData) != nil {
			pas = nil
		}

		for _, pa := range before {
			if isKeyPAData(pa) {
				pas = append(pas, pa)
			}
		}

		if b, err := asn1tools.Marshal(pas); err == nil {
			e.EData = b
		}
	}

	c.krberr = &e
}

func spakeValue(e messages.KRBError) ([]byte, bool) {
	var pas types.PADataSequence

	if pas.Unmarshal(e.EData) != nil {
		return nil, false
	}

	for _, pa := range pas {
		if pa.PADataType == patype.PA_SPAKE {
			return pa.PADataValue, true
		}
	}

	return nil, false
}
