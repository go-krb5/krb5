// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package spnego

import (
	"crypto/hmac"
	"encoding/hex"
	"errors"
	"fmt"
	"math"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/gssapi"
	"github.com/go-krb5/krb5/iana"
	"github.com/go-krb5/krb5/iana/chksumtype"
	"github.com/go-krb5/krb5/iana/flags"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/iana/msgtype"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
)

// APRepToken builds the AP-REP GSSAPI mech token that answers a verified AP-REQ.
//
// It must be called on a token whose Verify has succeeded: the session key it encrypts under comes
// out of the ticket, which is only decrypted as part of verifying, and the ctime/cusec come from
// the initiator's authenticator, which is only readable with that same key.
//
// ASVS v5.0.0-12.3.5 (L3 / FULL): only the service can decrypt the ticket, so the reply proves who it is.
func (m *KRB5Token) APRepToken() ([]byte, error) {
	if hex.EncodeToString(m.tokID) != TOK_ID_KRB_AP_REQ {
		return nil, errors.New("spnego: an AP-REP answers an AP-REQ, and this token is not one")
	}

	key := m.APReq.Ticket.DecryptedEncPart.Key
	if len(key.KeyValue) == 0 {
		return nil, errors.New("spnego: the ticket carries no session key; verify the AP-REQ before answering it")
	}

	// The sequence number is the acceptor's own, for the tokens it sends, and SHOULD be random rather than the
	// initiator's echoed back, https://www.rfc-editor.org/rfc/rfc4120#section-3.2.4
	seq, err := m.apRepSequenceNumber()
	if err != nil {
		return nil, err
	}

	// RFC4120 §3.2.4 (MUST / FULL): the time and microseconds of the reply are those of the authenticator.
	//
	// RFC1964 §1.1.2 (MUST / PARTIAL): the sequence number is included, unless the random number is zero. The encoder
	// leaves that out.
	enc := messages.EncAPRepPart{
		CTime:          m.APReq.Authenticator.CTime,
		Cusec:          m.APReq.Authenticator.Cusec,
		SequenceNumber: seq,
	}

	// The subkey the acceptor asserts, when it is configured to, https://www.rfc-editor.org/rfc/rfc4121#section-2
	subkey, err := m.assertedSubkey()
	if err != nil {
		return nil, err
	}

	enc.Subkey = subkey

	plain, err := enc.Marshal()
	if err != nil {
		return nil, fmt.Errorf("spnego: marshal EncAPRepPart: %w", err)
	}
	// The AP-REP is encrypted under the ticket's session key whether or not it asserts a subkey,
	// https://www.rfc-editor.org/rfc/rfc4120#section-3.2.4. KVNO 0 because a session key has no version: it exists
	// for this one exchange.
	//
	// RFC4120 §5.5.2 (INFO / FULL): the encrypted part has the key usage 12 and the session key of the ticket.
	// RFC4120 §8.1 (MUST / FULL): a service can prove its identity with an AP_REP.
	ed, err := crypto.GetEncryptedData(plain, key, keyusage.AP_REP_ENCPART, 0)
	if err != nil {
		return nil, fmt.Errorf("spnego: encrypt EncAPRepPart: %w", err)
	}

	rep := KRB5Token{
		OID:   m.OID,
		APRep: messages.APRep{PVNO: iana.PVNO, MsgType: msgtype.KRB_AP_REP, EncPart: ed},
	}
	rep.tokID, _ = hex.DecodeString(TOK_ID_KRB_AP_REP)

	return rep.Marshal()
}

// ResponseToken returns the SPNEGO token an acceptor sends back once AcceptSecContext has succeeded:
// a NegTokenResp with the negotiation marked complete, carrying the AP-REP when the AP-REQ asked for
// mutual authentication.
//
// It is a separate call rather than a fourth return value from AcceptSecContext so that an acceptor
// which does not do mutual authentication is unaffected, and so that a caller that does can decide
// per request; an HTTP acceptor puts this in WWW-Authenticate, a gRPC one in a response header.
func (s *SPNEGOToken) ResponseToken() ([]byte, error) {
	if !s.Init {
		return nil, errors.New("spnego: only an initiator's token is answered")
	}

	mt, ok := s.NegTokenInit.mechToken.(*KRB5Token)
	if !ok || mt == nil {
		return nil, errors.New("spnego: no verified KRB5 mech token to answer")
	}

	rep, err := acceptorAPRep(mt)
	if err != nil {
		return nil, err
	}

	// RFC4178 §4.2.2 (MUST / PARTIAL): this is the OID in the Kerberos token, which is not compared to the ones
	// that the initiator offered.
	// MS-SPNG §3.2.5 (MUST / PARTIAL): the OID of Windows 2000 is only answered with the same one if the Kerberos
	// token has it too, and not if just the list has it.
	// RFC4178 §3.2 (MUST / FULL): the AP-REP is in the reply.
	resp := NegTokenResp{
		NegState:      asn1.Enumerated(NegStateAcceptCompleted),
		SupportedMech: mt.OID,
		ResponseToken: rep,
	}

	// RFC4178 §5 (INFO / PARTIAL): the checksum that a checksum of the initiator is answered with is not in this reply.
	// The caller has to add it from SPNEGO.MechListMIC.
	return resp.Marshal()
}

func (s *SPNEGOToken) verifiedMechToken() *KRB5Token {
	var mt *KRB5Token
	if s.Init {
		mt, _ = s.NegTokenInit.mechToken.(*KRB5Token)
	} else if s.Resp {
		mt, _ = s.NegTokenResp.mechToken.(*KRB5Token)
	}

	return mt
}

func acceptorAPRep(mt *KRB5Token) ([]byte, error) {
	if mt == nil || !mutualRequested(mt) {
		return nil, nil
	}

	return mt.APRepToken()
}

func mutualRequested(mt *KRB5Token) bool {
	// Interoperability with Apache Kerby when allowed, not RFC 4120 Section 3.2.4, which has the client ask for the reply:
	// https://www.rfc-editor.org/rfc/rfc4120#section-3.2.4
	if mt.settings != nil && mt.settings.AnswerWithoutMutualRequest() {
		return true
	}

	// RFC4120 §3.2.4 (MUST / FULL): a client that sets MUTUAL-REQUIRED gets a reply.
	if types.IsFlagSet(&mt.APReq.APOptions, flags.APOptionMutualRequired) {
		return true
	}

	cksum := mt.APReq.Authenticator.Cksum.Checksum
	if mt.APReq.Authenticator.Cksum.CksumType != chksumtype.GSSAPI || len(cksum) < gssapi.ChecksumMinLen {
		return false
	}

	var c gssapi.AuthenticatorChecksum

	// A checksum too malformed to read is not a request. Verifying the AP_REQ is what rejects it; this only
	// decides whether to answer one that was already accepted.
	if err := c.Unmarshal(cksum); err != nil {
		return false
	}

	return c.Mutual()
}

// VerifyMutual checks the acceptor's reply and reports whether it proves the peer holds the service
// key. It is the initiator's half of what APRepToken produces, and it closes this package's own
// standing gap; KRB5Token.Verify still answers "verifying an AP_REP is not currently supported"
// for the generic case, which is the path a caller reaches without the session key this one kept.
//
// The proof is decryption: the AP-REP is encrypted under the ticket's session key, and only a peer
// that could decrypt the ticket ever saw it. The echoed ctime and cusec are then compared to what
// this initiator actually sent, which is what stops an AP-REP captured from an earlier exchange
// with the same service from being replayed at this one.
//
// If the reply has a mechListMIC, that has to be correct as well. RFC 4178 Section 5 makes it optional for a mechanism
// that both ends prefer, so a reply without one is accepted.
//
// ASVS v5.0.0-12.3.5 (L3 / FULL): a reply that doesn't prove that the service has the key of the ticket is an error.
func (s *SPNEGO) VerifyMutual(b []byte) error {
	if len(s.sessionKey.KeyValue) == 0 {
		return errors.New("spnego: this context never initiated, so there is no reply to check")
	}

	rep, mic, err := s.acceptorReply(b)
	if err != nil {
		return err
	}

	plain, err := s.decryptAPRep(rep)
	if err != nil {
		return err
	}

	var enc messages.EncAPRepPart
	if err := enc.Unmarshal(plain); err != nil {
		return fmt.Errorf("spnego: the AP-REP's encrypted part is malformed: %w", err)
	}

	// Compared at second precision plus cusec, which is the precision the protocol actually carries:
	// ctime travels as a GeneralizedTime and is truncated to the second on the wire, while the
	// sub-second part is what cusec is for. Comparing the initiator's in-memory time directly would
	// fail on the nanoseconds that never left the process.
	//
	// ASVS v5.0.0-2.2.3 (L2 / FULL): the reply has to be for this request, so an old one can't be replayed.
	// RFC4120 §3.2.5 (INFO / FULL): the time and microseconds of the reply are compared to those of the authenticator.
	// RFC4120 §8.1 (MUST / FULL): a client can have the service prove its identity, with the MutualAuthentication
	// option.
	if enc.CTime.Unix() != s.sentCTime.Unix() || enc.Cusec != s.sentCusec {
		return errors.New("spnego: the AP-REP echoes a different time than this exchange sent, so it answers another one")
	}

	// RFC 4121 Section 2 has a subkey the acceptor asserts here protect every per-message token from now on, and
	// Section 4.2.6 seeds the sequence numbers of the acceptor's tokens from the one it sends here.
	//
	// The context only changes once all of the reply has been verified.
	next := *s
	next.acceptorSubkey, next.acceptorSeqNum, next.acceptorReplied = enc.Subkey, seqNum(enc.SequenceNumber), true

	// Interoperability with Apache Kerby when allowed, not RFC 4121 Section 4.2.2, which has the messages flagged when the
	// acceptor sends a subkey: https://www.rfc-editor.org/rfc/rfc4121#section-4.2.2
	if newKRB5TokenOptions(s.tokenOptions...).apRepUnderSubkey && hmac.Equal(enc.Subkey.KeyValue, s.initiatorSubkey.KeyValue) {
		next.acceptorSubkey = types.EncryptionKey{}
	}

	// RFC4178 §5 (MAY / FULL): a reply without a checksum is accepted, as Kerberos is the first mechanism that was
	// offered.
	if mic != nil {
		if err = next.verifyAcceptorMechListMIC(mic); err != nil {
			return fmt.Errorf("spnego: %w", err)
		}
	}

	*s = next

	return nil
}

func (s *SPNEGO) verifyAcceptorMechListMIC(mic []byte) error {
	key, acceptorSubkey, err := s.protocolKey()
	if err != nil {
		return err
	}

	payload, err := mechListMICPayload(nil, s.mechTypes)
	if err != nil {
		return err
	}

	// RFC4178 §5 (MUST / FULL): an incorrect checksum of the acceptor ends the negotiation.
	seq, err := verifyMechListMIC(mic, payload, key, true, acceptorSubkey)
	if err != nil {
		return err
	}

	// The checksum is the first token of the acceptor, so its next one has the number after it.
	s.acceptorSeqNum = seq&math.MaxUint32 + 1

	return nil
}

func (s *SPNEGO) acceptorReply(b []byte) (rep messages.APRep, mic []byte, err error) {
	// Interoperability with Kerberos.NET when allowed, not RFC 4121 Section 4.1, which has all tokens framed:
	// https://www.rfc-editor.org/rfc/rfc4121#section-4.1
	//
	// RFC4121 §4.1 (MUST / FULL): a reply without the framing is refused unless AcceptUnframedAPRep is given.
	if newKRB5TokenOptions(s.tokenOptions...).unframedAPRep {
		if err = rep.Unmarshal(b); err == nil {
			return rep, nil, nil
		}
	}

	var resp NegTokenResp
	if err = resp.Unmarshal(b); err != nil {
		return rep, nil, fmt.Errorf("spnego: the acceptor's reply is not a NegTokenResp: %w", err)
	}

	// RFC4178 §4.2.2 (INFO / FULL): a reply with the state reject ends the negotiation.
	if NegState(resp.NegState) == NegStateReject {
		return rep, nil, errors.New("spnego: the acceptor rejected the negotiation")
	}

	// RFC4178 §5 (MUST / PARTIAL): the acceptor waits for a checksum after a reply with the state request-mic, or with a
	// checksum and the state accept-incomplete. The caller isn't told. Client, for HTTP, answers the former.
	// MS-SPNG §3.3.5 (MUST / FULL): the supportedMech of the reply is ignored here.
	if len(resp.ResponseToken) == 0 {
		return rep, nil, errors.New("spnego: the acceptor sent no AP-REP, so it has not proved who it is")
	}

	var mt KRB5Token
	if err = mt.Unmarshal(resp.ResponseToken); err != nil {
		return rep, nil, fmt.Errorf("spnego: the acceptor's response token is not a KRB5 token: %w", err)
	}

	if hex.EncodeToString(mt.tokID) != TOK_ID_KRB_AP_REP {
		return rep, nil, errors.New("spnego: the acceptor's response token is not an AP-REP")
	}

	return mt.APRep, resp.MechListMIC, nil
}

// ASVS v5.0.0-9.1.1 (L1 / FULL): the reply has to decrypt with the session key, or with the subkey that was sent
// encrypted with it.
func (s *SPNEGO) decryptAPRep(rep messages.APRep) ([]byte, error) {
	// RFC4120 §3.2.5 (INFO / FULL): the session key of the ticket is used and not the subkey. AcceptAPRepUnderSubkey
	// also allows the subkey.
	plain, err := crypto.DecryptEncPart(rep.EncPart, s.sessionKey, keyusage.AP_REP_ENCPART)
	if err == nil {
		return plain, nil
	}

	// Interoperability with Apache Kerby when allowed, not RFC 4120 Section 3.2.5, which says that "for encrypting the
	// KRB_AP_REP message, the sub-session key is not used": https://www.rfc-editor.org/rfc/rfc4120#section-3.2.5
	if newKRB5TokenOptions(s.tokenOptions...).apRepUnderSubkey {
		if plain, suberr := crypto.DecryptEncPart(rep.EncPart, s.initiatorSubkey, keyusage.AP_REP_ENCPART); suberr == nil {
			return plain, nil
		}
	}

	// This is the load-bearing failure: anything that did not hold the service key could not
	// have produced something that decrypts under the session key inside the ticket.
	return nil, fmt.Errorf("spnego: the AP-REP does not decrypt under this exchange's session key: %w", err)
}
