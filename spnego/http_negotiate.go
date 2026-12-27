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

// MaxNegotiationLegs bounds the number of SPNEGO tokens the client will send in answer to one request. RFC 4178
// negotiations with the Kerberos mechanism take one leg, or two when the target asks to continue, so the bound is
// slack; it is there because a target that keeps challenging would otherwise keep the client answering forever.
//
// ASVS v5.0.0-15.2.2: A server cannot keep the client answering challenges forever.
const MaxNegotiationLegs = 4

// negotiationAction is what a Negotiate challenge asks the client to do next.
type negotiationAction int

const (
	// negotiationStop means the exchange is over, or there is nothing this client can usefully send. The
	// challenging response is returned to the caller as it stands.
	negotiationStop negotiationAction = iota
	// negotiationInitiate means send the first token of an exchange.
	negotiationInitiate
	// negotiationContinue means send a token continuing an exchange the target asked to continue.
	negotiationContinue
	// negotiationAnswerMIC means verify the target's mechListMIC and answer it with one of the client's own.
	negotiationAnswerMIC
)

// negotiateChallenge returns the SPNEGO token in a Negotiate challenge, and reports whether the response is one.
func negotiateChallenge(resp *http.Response) ([]byte, bool, error) {
	if resp.StatusCode != http.StatusUnauthorized {
		return nil, false, nil
	}

	return negotiateHeader(resp)
}

// negotiateHeader returns the SPNEGO token of the Negotiate challenge in a response, and reports whether it carries
// one at all.
//
// RFC 9110 Section 11.6.1 lets a response carry several challenges, either in several WWW-Authenticate fields or as
// a comma separated list in one, and a challenge may carry a comma separated list of auth-params of its own. An
// element whose name is followed by "=" is one of those auth-params rather than a new challenge, and a comma inside
// a quoted string separates nothing. A challenge carrying a token is preferred over a bare Negotiate, since the token
// is the target's answer to the leg the client sent and the bare challenge only offers the scheme.
func negotiateHeader(resp *http.Response) ([]byte, bool, error) {
	var found bool

	for _, h := range resp.Header.Values(HTTPHeaderAuthResponse) {
		for _, element := range splitChallengeList(h) {
			name, rest := challengeName(element)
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

// negotiationNext decides what the client does with the token a target challenged it with.
func negotiationNext(token []byte) (negotiationAction, NegTokenResp, error) {
	var nr NegTokenResp

	if len(token) == 0 {
		return negotiationInitiate, nr, nil
	}

	init, nt, err := UnmarshalNegToken(token)
	if err != nil {
		return negotiationStop, nr, fmt.Errorf("could not read the SPNEGO challenge: %w", err)
	}

	if init {
		return negotiationStop, nr, errors.New("the SPNEGO challenge is a NegTokenInit, not a negotiation response from a target")
	}

	nr = nt.(NegTokenResp)

	// RFC 4178 Section 4.2.2 has the target name the mechanism it selected in its first reply. One that is named
	// and is not Kerberos is a mechanism this client cannot continue with.
	//
	// ASVS v5.0.0-9.1.2: A server cannot have the client use another mechanism than Kerberos.
	if len(nr.SupportedMech) > 0 && !isKerberosMech(nr.SupportedMech) {
		return negotiationStop, nr, nil
	}

	switch nr.State() {
	case NegStateAcceptIncomplete:
		return negotiationContinue, nr, nil
	case NegStateRequestMIC:
		// Section 5(c)(IV): where the optimistic token is also the last mechanism token, which is always so for
		// this client because it offers one mechanism, a target asking for the MIC exchange "MUST include a
		// mechlistMIC token in that first reply". Without it there is nothing to verify and no way to proceed
		// that would not amount to answering an unauthenticated request for a MIC.
		if len(nr.MechListMIC) == 0 {
			// ASVS v5.0.0-16.5.3: A missing checksum is an error.
			return negotiationStop, nr, errors.New("the target asked for the mechListMIC exchange but sent no mechListMIC of its own")
		}

		return negotiationAnswerMIC, nr, nil
	default:
		// accept-completed ends the negotiation and reject terminates it. Either way there is nothing to send.
		return negotiationStop, nr, nil
	}
}

// negotiate sets the Authorization header for the next leg of an exchange, reporting whether there is a leg to send.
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
			// ASVS v5.0.0-12.3.5: The server has to prove its identity.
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

// setSPNEGOContinuationHeader sets the Authorization header for a leg continuing an exchange the target asked to
// continue.
//
// RFC 4178 Section 4.2.2 carries this in a NegTokenResp and not another NegTokenInit, and the initiator names no
// supportedMech there because that field appears "only in the first reply from the target"; the mech token itself
// names the mechanism. The AP_REQ is built afresh rather than reused, since the one already sent has been seen by
// the target and a service that keeps a replay cache would refuse it.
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

// setSPNEGOMechListMICHeader answers a target's request-mic, as RFC 4178 Section 5(c)(IV) describes: "The initiator
// MUST verify the received mechlistMIC token and generate a mechlistMIC token to send back to the target."
//
// The MIC is protected with the key of the context the exchange established, s, chosen as RFC 4121 Section 2
// describes. Where there is no such context the session key of the service ticket is used.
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

	// ASVS v5.0.0-9.1.1: The list of mechanisms is verified, so a downgrade is detected.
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

// negotiationMechToken builds the Kerberos mech token for a leg of a negotiation.
func negotiationMechToken(cl *client.Client, spn string, opts ...KRB5TokenOption) (KRB5Token, error) {
	tkt, key, err := serviceTicket(cl, spn, opts...)
	if err != nil {
		return KRB5Token{}, fmt.Errorf("could not get the service ticket for %s: %w", spn, err)
	}

	mt, err := NewKRB5TokenAPREQ(cl, tkt, key, []int{gssapi.ContextFlagInteg, gssapi.ContextFlagConf}, []int{}, opts...)
	if err != nil {
		return mt, fmt.Errorf("could not build the KRB5 token: %w", err)
	}

	return mt, nil
}

// setNegotiationHeader base64 encodes a negotiation token into the request's Authorization header.
func setNegotiationHeader(r *http.Request, nr NegTokenResp) error {
	b, err := nr.Marshal()
	if err != nil {
		return fmt.Errorf("could not marshal the SPNEGO negotiation token: %w", err)
	}

	r.Header.Set(HTTPHeaderAuthRequest, HTTPHeaderAuthResponseValueKey+" "+base64.StdEncoding.EncodeToString(b))

	return nil
}

// requestSPN resolves the service principal name for a request, deriving it from the request when none is
// configured, exactly as SetSPNEGOHeader does.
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

		// DEFAULT MISS ASVS v5.0.0-12.3.5: The identity of a server should not depend on DNS. With
		// dns_canonicalize_hostname set to fallback it does when the KDC doesn't know the name.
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

// initiatorMechTypes returns the mechanism list this library offers as a SPNEGO initiator. It holds Kerberos alone,
// which is the only mechanism implemented here, and it is what a mechListMIC computed by this initiator protects.
func initiatorMechTypes() []asn1.ObjectIdentifier {
	return []asn1.ObjectIdentifier{gssapi.OIDKRB5.OID()}
}
