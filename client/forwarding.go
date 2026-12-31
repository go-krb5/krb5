// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"errors"
	"fmt"
	"net"

	"github.com/go-krb5/krb5/krberror"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
)

func errNotForwardable() error {
	return fmt.Errorf("%w: the KDC will not honour a FORWARDED request against it. Either forwardable = true is not set in the libdefaults section of krb5.conf, or the account is barred from delegation: in Active Directory by the ADS_UF_NOT_DELEGATED bit (\"Account is sensitive and cannot be delegated\") or by membership of Protected Users, both of which withhold the FORWARDABLE flag however it is requested", ErrNotForwardable)
}

// ForwardedTGT obtains a ticket-granting ticket for this client marked FORWARDED, for delegating the client's
// identity to the service named by spn as described by RFC 4121 Section 4.1.1.
//
// The ticket returned is deliberately not added to the client's ticket cache. It is a credential intended for
// another host, and handing it back from GetCachedTicket, or letting it stand in for the client's own session TGT,
// would be a correctness bug. Callers use it once and discard it.
//
// Addresses are supplied only when the client's own TGT has them, matching MIT's krb5_fwd_tgt_creds. With this
// library's NoAddresses default the forwarded ticket is addressless, which RFC 4120 Section 2.6 blesses.
//
// svcKey is the session key of the service ticket the delegation accompanies. MS-KILE Section 3.3.5.7.4 has the
// client "set the etype field of the TGS-REQ to the contents of the keytype field in the previous TGS-REP", so
// that the KDC issues the forwarded ticket with a session key the application server can use; svcKey's type is
// that keytype. If the KDC refuses that encryption type the request is retried once with the configured defaults,
// mirroring MIT's krb5_fwd_tgt_creds, which does the same rather than failing the delegation outright.
func (cl *Client) ForwardedTGT(spn types.PrincipalName, svcKey types.EncryptionKey) (tkt messages.Ticket, dep messages.EncKDCRepPart, err error) {
	// The session is ensured before the forwardable check, not after: it is the only path (via ensureValidSession's
	// refreshSession -> realmLogin) by which a stale session picks up a FORWARDABLE flag from a fresh AS-REQ, e.g.
	// after an operator flips LibDefaults.Forwardable at runtime. Checking forwardable first would short-circuit
	// exactly the re-login that could satisfy the request. When the existing session is still valid,
	// ensureValidSession's fast path returns without any network I/O, so this costs nothing in the common case.
	self, err := cl.home()
	if err != nil {
		return tkt, dep, err
	}

	realm := self.realm

	tgt, sessionKey, err := cl.sessionTGT(realm)
	if err != nil {
		return tkt, dep, err
	}

	s, ok := cl.sessions.get(realm)
	if !ok {
		return tkt, dep, fmt.Errorf("could not find TGT session for %s", realm)
	}

	// ASVS v5.0.0-8.2.1 (L1 / FULL): the identity of the client is only delegated if the KDC marked its ticket as
	// forwardable.
	// RFC4120 §2 (MUST / FULL): that the KDC has made the ticket forwardable is confirmed before it is forwarded.
	if !s.forwardable() {
		return tkt, dep, errNotForwardable()
	}

	var addrs types.HostAddresses

	if s.addressed() {
		if addrs, err = spnHostAddresses(spn); err != nil {
			return tkt, dep, err
		}
	}

	// MS-KILE §3.2.5.6 (SHOULD / FULL): PA-SUPPORTED-ENCTYPES has the types that both the KDC and the application
	// server have announced.
	supported := s.supported()
	if e, ok := cl.cache.getEntry(spn.PrincipalNameString()); ok {
		supported = supported.Intersect(e.SupportedETypes)
	}

	// MS-KILE §3.2.5.6 (SHOULD / FULL): the only encryption type of the request is that of the session key of the
	// service ticket.
	tkt, dep, err = cl.forwardedTGSExchange(realm, tgt, sessionKey, addrs, []int32{svcKey.KeyType}, supported)
	if err == nil || !kdcRefused(err) {
		return tkt, dep, err
	}

	// MIT's krb5_fwd_tgt_creds retries with an unrestricted encryption type when the KDC rejects the pinned one,
	// rather than failing the delegation. The pinned type is a MS-KILE SHOULD chosen to suit the application
	// server; a KDC that cannot honor it has not said the delegation itself is impossible.
	cl.Log("KDC refused a forwarded TGT with encryption type %d, retrying with the configured defaults", svcKey.KeyType)

	return cl.forwardedTGSExchange(realm, tgt, sessionKey, addrs, nil, supported)
}

func kdcRefused(err error) bool {
	_, ok := errors.AsType[messages.KRBError](err)

	return ok
}

func (cl *Client) forwardedTGSExchange(realm string, tgt messages.Ticket, sessionKey types.EncryptionKey, addrs types.HostAddresses, etypes []int32, supported types.SupportedETypes) (tkt messages.Ticket, dep messages.EncKDCRepPart, err error) {
	req, err := messages.NewForwardedTGSReq(cl.principal().name, realm, realm, cl.Config, tgt, sessionKey, addrs, etypes, supported)
	if err != nil {
		return tkt, dep, krberror.Errorf(err, krberror.KRBMsgError, "failed to generate a forwarded TGS_REQ")
	}

	b, err := req.Marshal()
	if err != nil {
		return tkt, dep, krberror.Errorf(err, krberror.EncodingError, "failed to marshal the forwarded TGS_REQ")
	}

	r, err := cl.sendToKDC(b, realm)
	if err != nil {
		// Wrapped with %w rather than krberror.Errorf, which does not implement Unwrap: the caller needs
		// errors.As to recover a KRB_ERROR so it can tell a KDC refusal from a network failure.
		return tkt, dep, fmt.Errorf("error requesting a forwarded TGT: %w", err)
	}

	var rep messages.TGSRep

	if err = rep.Unmarshal(r); err != nil {
		return tkt, dep, krberror.Errorf(err, krberror.EncodingError, "failed to process the forwarded TGS_REP")
	}

	// ASVS v5.0.0-9.1.1 (L1 / FULL): the reply is verified with the session key before its contents are used.
	if err = rep.DecryptEncPart(sessionKey); err != nil {
		return tkt, dep, krberror.Errorf(err, krberror.DecryptingError, "failed to decrypt the forwarded TGS_REP")
	}

	// ASVS v5.0.0-2.2.3 (L2 / FULL): the reply has to match the request that was sent.
	// RFC4120 §2 (MUST / NONE): the client has to confirm that the ticket meets its needs. Whether it has the FORWARDED
	// and FORWARDABLE flags that were asked for is not checked.
	if ok, err := rep.Verify(cl.Config, req); !ok {
		return tkt, dep, krberror.Errorf(err, krberror.KRBMsgError, "the forwarded TGS_REP is not valid")
	}

	// ASVS v5.0.0-14.2.2 (L2 / FULL): the delegated ticket isn't kept in the cache.
	return rep.Ticket, rep.DecryptedEncPart, nil
}

func spnHostAddresses(spn types.PrincipalName) (types.HostAddresses, error) {
	if len(spn.NameString) < 2 {
		return nil, fmt.Errorf("cannot determine the host to forward a ticket to from service principal %s: it is not host based", spn.PrincipalNameString())
	}

	ips, err := net.LookupIP(spn.NameString[1])
	if err != nil {
		return nil, fmt.Errorf("could not resolve %s to forward a ticket to it: %w", spn.NameString[1], err)
	}

	return types.HostAddressesFromNetIPs(ips), nil
}
