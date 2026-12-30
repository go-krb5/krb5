// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package spnego

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/client"
	"github.com/go-krb5/krb5/gssapi"
	"github.com/go-krb5/krb5/iana/errorcode"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
)

type negotiationAction int

const (
	negotiationStop negotiationAction = iota
	negotiationInitiate
	negotiationContinue
	negotiationAnswerMIC
)

func negotiateChallenge(resp *http.Response) ([]byte, bool, error) {
	if resp.StatusCode != http.StatusUnauthorized {
		return nil, false, nil
	}

	return negotiateHeader(resp)
}

func negotiateHeader(resp *http.Response) ([]byte, bool, error) {
	var found bool

	// RFC7235 §4.1 (INFO / FULL): every header is read, and every challenge in it. A comma in a quoted string does not
	// separate them.
	for _, h := range resp.Header.Values(HTTPHeaderAuthResponse) {
		for _, element := range splitChallengeList(h) {
			name, rest := challengeName(element)
			// RFC7235 §2.1 (INFO / FULL): the case of the scheme does not matter.
			if name == "" || strings.HasPrefix(rest, "=") || !strings.EqualFold(name, HTTPHeaderAuthResponseValueKey) {
				continue
			}

			found = true

			if rest == "" || isAuthParam(rest) {
				continue
			}

			b, err := base64.StdEncoding.DecodeString(rest)
			if err != nil {
				return nil, true, fmt.Errorf("error in base64 decoding the negotiation challenge: %w", err)
			}

			return b, true, nil
		}
	}

	return nil, found, nil
}

func splitChallengeList(h string) []string {
	var (
		elements []string
		start    int
		quoted   bool
	)

	for i := 0; i < len(h); i++ {
		switch c := h[i]; {
		case quoted && c == '\\':
			i++
		case c == '"':
			quoted = !quoted
		case !quoted && c == ',':
			elements = append(elements, h[start:i])
			start = i + 1
		}
	}

	return append(elements, h[start:])
}

func challengeName(element string) (string, string) {
	element = strings.TrimSpace(element)

	end := strings.IndexAny(element, " \t=")
	if end < 0 {
		return element, ""
	}

	return element[:end], strings.TrimLeft(element[end:], " \t")
}

func isAuthParam(s string) bool {
	name, rest := challengeName(s)

	return name != "" && strings.HasPrefix(rest, "=") && !isToken68(s)
}

func isToken68(s string) bool {
	body := strings.TrimRight(s, "=")
	if body == "" {
		return false
	}

	for _, c := range body {
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case strings.ContainsRune("-._~+/", c):
		default:
			return false
		}
	}

	return true
}

func negotiationNext(token []byte) (negotiationAction, NegTokenResp, error) {
	var nr NegTokenResp

	if len(token) == 0 {
		return negotiationInitiate, nr, nil
	}

	// MS-SPNG §3.3.5 (MUST / NONE): a token has to be complete. The fragments of one are not assembled.
	init, nt, err := UnmarshalNegToken(token)
	if err != nil {
		return negotiationStop, nr, fmt.Errorf("could not read the SPNEGO challenge: %w", err)
	}

	// MS-SPNG §3.3.5.2 (SHOULD / NONE): a NegTokenInit2 from the server is refused.
	//
	// RFC7546 §3.7 (INFO / PARTIAL): a token that doesn't fit is refused. How long to wait for one is left to the
	// timeout of the http.Client.
	if init {
		return negotiationStop, nr, errors.New("the SPNEGO challenge is a NegTokenInit, not a negotiation response from a target")
	}

	nr = nt.(NegTokenResp)

	// RFC 4178 Section 4.2.2 has the target name the mechanism it selected in its first reply. One that is named
	// and is not Kerberos is a mechanism this client cannot continue with.
	//
	// ASVS v5.0.0-2.2.1 (L1 / FULL): a server can't have the client use another mechanism than Kerberos.
	// MS-SPNG §3.3.5 (MUST / PARTIAL): supportedMech has to be ignored in a reply after the first. One that is not
	// Kerberos ends the negotiation in any reply.
	// MS-SPNG §3.3.5 (SHOULD / PARTIAL): a later reply with a supportedMech is only accepted if it is Kerberos.
	if len(nr.SupportedMech) > 0 && !isKerberosMech(nr.SupportedMech) {
		return negotiationStop, nr, nil
	}

	switch nr.State() {
	// RFC4178 §5 (INFO / NONE): a checksum with this state and the last Kerberos token has to be verified and answered
	// with one. It is not read, and a new AP-REQ is sent instead.
	case NegStateAcceptIncomplete:
		return negotiationContinue, nr, nil
	case NegStateRequestMIC:
		// Section 5(c)(IV): where the optimistic token is also the last mechanism token, which is always so for
		// this client because it offers one mechanism, a target asking for the MIC exchange "MUST include a
		// mechlistMIC token in that first reply". Without it there is nothing to verify and no way to proceed
		// that would not amount to answering an unauthenticated request for a MIC.
		//
		// RFC4178 §5 (MUST / FULL): the negotiation ends if the target asks for a checksum without sending its own.
		if len(nr.MechListMIC) == 0 {
			// ASVS v5.0.0-16.5.3 (L2 / FULL): a target that asks for a checksum without sending its own is an error.
			return negotiationStop, nr, errors.New("the target asked for the mechListMIC exchange but sent no mechListMIC of its own")
		}

		return negotiationAnswerMIC, nr, nil
	default:
		// accept-completed ends the negotiation and reject terminates it. Either way there is nothing to send.
		return negotiationStop, nr, nil
	}
}

func (c *Client) negotiate(req *http.Request, resp *http.Response, token []byte) (bool, error) {
	action, nr, err := negotiationNext(token)
	if err != nil {
		return false, err
	}

	opts := c.requestTokenOptions(resp)

	switch action {
	case negotiationInitiate:
		s, err := setSPNEGOHeader(c.krb5Client, req, c.spn, opts...)
		c.expectAcceptor(s, opts)

		return true, err
	case negotiationContinue:
		s, err := setSPNEGOContinuationHeader(c.krb5Client, req, c.spn, opts...)
		c.expectAcceptor(s, opts)

		return true, err
	case negotiationAnswerMIC:
		// The AP-REP is read whether or not mutual authentication was asked for: a subkey the acceptor asserts in
		// it protects the mechListMIC the target sent and the one this client answers with, RFC 4121 Section 2.
		if c.pending != nil && len(nr.ResponseToken) > 0 {
			if err = c.pending.VerifyMutual(token); err != nil {
				return false, err
			}

			c.exchange = nil
		}

		return true, setSPNEGOMechListMICHeader(c.krb5Client, req, c.spn, c.pending, nr.MechListMIC, opts...)
	default:
		return false, nil
	}
}

func (c *Client) expectAcceptor(s *SPNEGO, opts []KRB5TokenOption) {
	c.exchange = nil
	c.pending = s

	if s != nil && newKRB5TokenOptions(opts...).mutual {
		c.exchange = s
	}
}

func setSPNEGOContinuationHeader(cl *client.Client, r *http.Request, spn string, opts ...KRB5TokenOption) (*SPNEGO, error) {
	spn, err := requestSPN(cl, r, spn, opts...)
	if err != nil {
		return nil, err
	}

	mt, err := negotiationMechToken(cl, spn, opts...)
	if err != nil {
		return nil, err
	}

	b, err := mt.Marshal()
	if err != nil {
		return nil, fmt.Errorf("could not marshal the KRB5 token continuing the negotiation: %w", err)
	}

	// RFC4178 §4.2.2 (MUST / FULL): the initiator never sends supportedMech, which is only for the first reply.
	if err = setNegotiationHeader(r, NegTokenResp{
		NegState:      asn1.Enumerated(NegStateAcceptIncomplete),
		ResponseToken: b,
	}); err != nil {
		return nil, err
	}

	s := SPNEGOClient(cl, spn, opts...)
	s.rememberExchange(mt.key, NegTokenInit{mechToken: &mt})

	return s, nil
}

func setSPNEGOMechListMICHeader(cl *client.Client, r *http.Request, spn string, s *SPNEGO, targetMIC []byte, opts ...KRB5TokenOption) error {
	var (
		key            types.EncryptionKey
		acceptorSubkey bool
		err            error
	)

	if s != nil {
		key, acceptorSubkey, err = s.protocolKey()
	} else {
		key, err = mechListMICServiceKey(cl, r, spn, opts...)
	}

	if err != nil {
		return err
	}

	payload, err := mechListMICPayload(nil, initiatorMechTypes())
	if err != nil {
		return err
	}

	// RFC4178 §5 (MUST / FULL): the checksum of the target has to be correct before the client answers with its own.
	targetSeq, err := verifyMechListMIC(targetMIC, payload, key, true, acceptorSubkey)
	if err != nil {
		return err
	}

	// The target's MIC is a per-message token of the context, so it consumes the acceptor's sequence number as
	// GSS_GetMIC does in MIT krb5, and the target's first Wrap token after it carries the next one.
	if s != nil {
		s.acceptorSeqNum, s.acceptorReplied = int64(targetSeq&0xffffffff)+1, true
	}

	var seq uint64

	if s != nil {
		seq = seqNum(s.sentSeqNum)
	}

	mic, err := newSequencedMechListMIC(payload, key, false, acceptorSubkey, seq)
	if err != nil {
		return err
	}

	// The client's MIC consumes the initiator's sequence number in the same way, so the first Wrap token the client
	// sends after it carries the next one.
	if s != nil {
		s.sentSeqNum = int64(seq) + 1
	}

	// RFC4178 §5 (MUST / FULL): the checksum of the client is sent back to the target.
	return setNegotiationHeader(r, NegTokenResp{
		NegState:    asn1.Enumerated(NegStateAcceptCompleted),
		MechListMIC: mic,
	})
}

func mechListMICServiceKey(cl *client.Client, r *http.Request, spn string, opts ...KRB5TokenOption) (types.EncryptionKey, error) {
	spn, err := requestSPN(cl, r, spn, opts...)
	if err != nil {
		return types.EncryptionKey{}, err
	}

	_, key, err := serviceTicket(cl, spn, opts...)
	if err != nil {
		return types.EncryptionKey{}, fmt.Errorf("could not get the service ticket to verify the mechListMIC: %w", err)
	}

	return key, nil
}

func negotiationMechToken(cl *client.Client, spn string, opts ...KRB5TokenOption) (KRB5Token, error) {
	tkt, key, err := serviceTicket(cl, spn, opts...)
	if err != nil {
		return KRB5Token{}, fmt.Errorf("could not get the service ticket for %s: %w", spn, err)
	}

	// RFC4178 §3 (INFO / FULL): integrity protection is always requested.
	mt, err := NewKRB5TokenAPREQ(cl, tkt, key, []int{gssapi.ContextFlagInteg, gssapi.ContextFlagConf}, []int{}, opts...)
	if err != nil {
		return mt, fmt.Errorf("could not build the KRB5 token: %w", err)
	}

	return mt, nil
}

func setNegotiationHeader(r *http.Request, nr NegTokenResp) error {
	b, err := nr.Marshal()
	if err != nil {
		return fmt.Errorf("could not marshal the SPNEGO negotiation token: %w", err)
	}

	r.Header.Set(HTTPHeaderAuthRequest, HTTPHeaderAuthResponseValueKey+" "+base64.StdEncoding.EncodeToString(b))

	return nil
}

func requestSPN(cl *client.Client, r *http.Request, spn string, opts ...KRB5TokenOption) (string, error) {
	if spn != "" {
		return spn, nil
	}

	// Where dns_canonicalize_hostname is fallback the name is derived from the hostname as given, and is
	// canonicalized with DNS only if the KDC does not know that principal, which is how MIT krb5's k5_canonprinc
	// tries the two. A ticket obtained on behalf of another user names its service already, so there is nothing to
	// ask the KDC.
	if canonicalizeHostnameFallback(cl) && newKRB5TokenOptions(opts...).onBehalfOf == nil {
		pn, err := setRequestSPN(r, false)
		if err != nil {
			return "", err
		}

		var krbErr messages.KRBError

		if err = probeServiceTicket(cl, pn.PrincipalNameString()); !errors.As(err, &krbErr) || krbErr.ErrorCode != errorcode.KDC_ERR_S_PRINCIPAL_UNKNOWN {
			return pn.PrincipalNameString(), nil
		}

		cl.Log("the KDC does not know %s, canonicalizing the hostname with DNS", pn.PrincipalNameString())

		// ASVS v5.0.0-12.3.5 (L3 / PARTIAL): with dns_canonicalize_hostname = fallback, DNS decides which service gets
		// the ticket if the KDC doesn't know the name.
		if pn, err = setRequestSPN(r, true); err != nil {
			return "", err
		}

		return pn.PrincipalNameString(), nil
	}

	pn, err := setRequestSPN(r, canonicalizeHostname(cl))
	if err != nil {
		return "", err
	}

	return pn.PrincipalNameString(), nil
}

func initiatorMechTypes() []asn1.ObjectIdentifier {
	// RFC4178 §3.1 (MUST / FULL): the list only has Kerberos, so neither SPNEGO nor a mechanism without credentials.
	// MS-SPNG §3.1.5.2 (SHOULD / PARTIAL): Kerberos has its standard OID. The one for user-to-user authentication is
	// not supported.
	return []asn1.ObjectIdentifier{gssapi.OIDKRB5.OID()}
}
