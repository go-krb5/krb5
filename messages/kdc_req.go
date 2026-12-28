// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package messages

// Reference: https://www.ietf.org/rfc/rfc4120.txt
// Section: 5.4.1.

import (
	"crypto/rand"
	"fmt"
	"math"
	"math/big"
	"time"

	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/asn1tools"
	"github.com/go-krb5/krb5/config"
	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/iana"
	"github.com/go-krb5/krb5/iana/asn1apptag"
	"github.com/go-krb5/krb5/iana/flags"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/iana/msgtype"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/iana/patype"
	"github.com/go-krb5/krb5/krberror"
	"github.com/go-krb5/krb5/types"
)

type marshalKDCReq struct {
	PVNO    int                  `asn1:"explicit,tag:1"`
	MsgType int                  `asn1:"explicit,tag:2"`
	PAData  types.PADataSequence `asn1:"explicit,optional,tag:3"`
	ReqBody asn1.RawValue        `asn1:"explicit,tag:4"`
}

// KDCReqFields represents the KRB_KDC_REQ fields.
type KDCReqFields struct {
	PVNO    int
	MsgType int
	PAData  types.PADataSequence
	ReqBody KDCReqBody
	Renewal bool

	// client is the client of a TGS-REQ made here. It is not in the body, since RFC 4120 Section 5.4.1 has the cname
	// there "Used only in AS-REQ". The authenticator names the client, and Verify compares the reply with this.
	client types.PrincipalName
}

// ASReq implements RFC 4120 KRB_AS_REQ: https://tools.ietf.org/html/rfc4120#section-5.4.1.
type ASReq struct {
	KDCReqFields
}

// TGSReq implements RFC 4120 KRB_TGS_REQ: https://tools.ietf.org/html/rfc4120#section-5.4.1.
type TGSReq struct {
	KDCReqFields
}

type marshalKDCReqBody struct {
	KDCOptions  asn1.BitString      `asn1:"explicit,tag:0"`
	CName       types.PrincipalName `asn1:"explicit,optional,tag:1"`
	Realm       string              `asn1:"general,explicit,tag:2"`
	SName       types.PrincipalName `asn1:"explicit,optional,tag:3"`
	From        time.Time           `asn1:"generalized,explicit,optional,tag:4"`
	Till        time.Time           `asn1:"generalized,explicit,tag:5"`
	RTime       time.Time           `asn1:"generalized,explicit,optional,tag:6"`
	Nonce       int                 `asn1:"explicit,tag:7"`
	EType       []int32             `asn1:"explicit,tag:8"`
	Addresses   []types.HostAddress `asn1:"explicit,optional,tag:9"`
	EncAuthData types.EncryptedData `asn1:"explicit,optional,tag:10"`
	// Ticket needs to be a raw value as it is wrapped in an APPLICATION tag.
	AdditionalTickets asn1.RawValue `asn1:"explicit,optional,tag:11"`
}

// KDCReqBody implements the KRB_KDC_REQ request body.
type KDCReqBody struct {
	KDCOptions        asn1.BitString      `asn1:"explicit,tag:0"`
	CName             types.PrincipalName `asn1:"explicit,optional,tag:1"`
	Realm             string              `asn1:"general,explicit,tag:2"`
	SName             types.PrincipalName `asn1:"explicit,optional,tag:3"`
	From              time.Time           `asn1:"generalized,explicit,optional,tag:4"`
	Till              time.Time           `asn1:"generalized,explicit,tag:5"`
	RTime             time.Time           `asn1:"generalized,explicit,optional,tag:6"`
	Nonce             int                 `asn1:"explicit,tag:7"`
	EType             []int32             `asn1:"explicit,tag:8"`
	Addresses         []types.HostAddress `asn1:"explicit,optional,tag:9"`
	EncAuthData       types.EncryptedData `asn1:"explicit,optional,tag:10"`
	AdditionalTickets []Ticket            `asn1:"explicit,optional,tag:11"`
}

// NewASReqForTGT generates a new KRB_AS_REQ struct for a TGT request.
func NewASReqForTGT(realm string, c *config.Config, cname types.PrincipalName) (ASReq, error) {
	sname := types.PrincipalName{
		NameType:   nametype.KRB_NT_SRV_INST,
		NameString: []string{"krbtgt", realm},
	}

	return NewASReq(realm, c, cname, sname)
}

// NewASReqForChgPasswd generates a new KRB_AS_REQ struct for a change password request.
func NewASReqForChgPasswd(realm string, c *config.Config, cname types.PrincipalName) (ASReq, error) {
	sname := types.PrincipalName{
		NameType:   nametype.KRB_NT_SRV_INST,
		NameString: []string{"kadmin", "changepw"},
	}

	return NewASReq(realm, c, cname, sname)
}

// NewASReq generates a new KRB_AS_REQ struct for a given SNAME.
func NewASReq(realm string, c *config.Config, cname, sname types.PrincipalName) (ASReq, error) {
	// UNAVOIDABLE MISS ASVS v5.0.0-11.5.1: A nonce should have at least 128 bits of entropy. This is from a CSPRNG but
	// only has 31 bits, as RFC 4120 has a nonce of 32 bits. The integrity of a reply doesn't depend on it.
	nonce, err := rand.Int(rand.Reader, big.NewInt(math.MaxInt32))
	if err != nil {
		return ASReq{}, err
	}

	// MIT krb5 lets a realm's subsection of [libdefaults] override the options of an initial ticket request for a
	// client of that realm.
	l := c.LibDefaultsForRealm(realm)

	t := time.Now().UTC()
	// Copy the default options to make this thread safe.
	kopts := types.NewKrbFlags()
	// ASVS v5.0.0-15.4.1: The shared configuration is copied, so that requests made at the same time don't change it.
	copy(kopts.Bytes, l.KDCDefaultOptions.Bytes)
	kopts.BitLength = l.KDCDefaultOptions.BitLength

	a := ASReq{
		KDCReqFields{
			PVNO:    iana.PVNO,
			MsgType: msgtype.KRB_AS_REQ,
			PAData:  types.PADataSequence{},
			ReqBody: KDCReqBody{
				KDCOptions: kopts,
				Realm:      realm,
				CName:      cname,
				SName:      sname,
				// ASVS v5.0.0-7.3.2: A ticket is asked for with a limited lifetime.
				Till:  t.Add(l.TicketLifetime),
				Nonce: int(nonce.Int64()),
				// ASVS v5.0.0-9.1.2, v5.0.0-11.2.2: The KDC can only choose an encryption type from this configured
				// list.
				EType: l.DefaultTktEnctypeIDs,
			},
		},
	}
	if l.Forwardable {
		// ASVS v5.0.0-13.2.2: The identity can only be delegated if the configuration has asked for it, which isn't the
		// default.
		types.SetFlag(&a.ReqBody.KDCOptions, flags.Forwardable)
	}

	if l.Canonicalize {
		types.SetFlag(&a.ReqBody.KDCOptions, flags.Canonicalize)
	}

	if l.Proxiable {
		types.SetFlag(&a.ReqBody.KDCOptions, flags.Proxiable)
	}

	if l.RenewLifetime != 0 {
		types.SetFlag(&a.ReqBody.KDCOptions, flags.Renewable)
		// ASVS v5.0.0-7.3.2: Renewal has an absolute limit.
		a.ReqBody.RTime = t.Add(l.RenewLifetime)
	}

	// DEFAULT MISS ASVS v5.0.0-8.2.4: Access can depend on the address of a client. Tickets have no addresses by
	// default, so a stolen one with its key works from anywhere.
	if !l.NoAddresses {
		ha, err := types.LocalHostAddresses()
		if err != nil {
			return a, fmt.Errorf("could not get local addresses: %w", err)
		}

		ha = append(ha, types.HostAddressesFromNetIPs(l.ExtraAddresses)...)
		a.ReqBody.Addresses = ha
	}

	return a, nil
}

// NewTGSReq generates a new KRB_TGS_REQ struct.
func NewTGSReq(cname types.PrincipalName, paRealm, kdcRealm string, c *config.Config, tgt Ticket, sessionKey types.EncryptionKey, sname types.PrincipalName, renewal bool) (TGSReq, error) {
	a, err := tgsReq(cname, sname, kdcRealm, renewal, c)
	if err != nil {
		return a, err
	}

	err = a.setPAData(paRealm, tgt, sessionKey)

	return a, err
}

// NewForwardedTGSReq generates a TGS_REQ for a forwarded ticket-granting ticket, for delegating the client's
// identity to a service as described by RFC 4121 Section 4.1.1.
//
// The service requested is the client realm's own krbtgt, since what is forwarded is a TGT rather than a service
// ticket. FORWARDED asks for the forwarding, and RFC 4121 Section 4.1.1 says the resulting ticket "SHOULD have its
// forwardable flag set", so FORWARDABLE is requested too.
//
// RFC 4120 Section 3.3 makes this honoured "only if the FORWARDABLE flag is set in the TGT" supplied; a KDC will
// otherwise answer KDC_ERR_BADOPTION.
//
// addrs are the addresses of the host the resulting ticket is to be valid from. Pass nil for an addressless
// forwarded ticket, which RFC 4120 Section 2.6 blesses and which is what MIT sends whenever the source TGT is
// itself addressless.
//
// etypes replaces the configured default encryption types when non-empty. MS-KILE Section 3.3.5.7.4 has the client
// "set the etype field of the TGS-REQ to the contents of the keytype field in the previous TGS-REP to specify the
// common encryption type", so that the KDC issues the forwarded ticket with a session key the application server
// can actually use. Pass nil to leave the configured defaults in place.
//
// supported advertises the encryption types the KDC and the application server both support, which MS-KILE has the
// client send as PA-SUPPORTED-ENCTYPES alongside the pinned etype. A zero value appends nothing.
func NewForwardedTGSReq(cname types.PrincipalName, crealm, kdcRealm string, c *config.Config, tgt Ticket, sessionKey types.EncryptionKey, addrs types.HostAddresses, etypes []int32, supported types.SupportedETypes) (TGSReq, error) {
	sname := types.PrincipalName{
		NameType:   nametype.KRB_NT_SRV_INST,
		NameString: []string{"krbtgt", crealm},
	}

	a, err := tgsReq(cname, sname, kdcRealm, false, c)
	if err != nil {
		return a, err
	}

	types.SetFlag(&a.ReqBody.KDCOptions, flags.Forwarded)
	types.SetFlag(&a.ReqBody.KDCOptions, flags.Forwardable)

	// ASVS v5.0.0-8.2.4: A forwarded ticket can be limited to the addresses of a host.
	a.ReqBody.Addresses = addrs

	if len(etypes) > 0 {
		a.ReqBody.EType = etypes
	}

	if err = a.setPAData(crealm, tgt, sessionKey); err != nil {
		return a, err
	}

	// setPAData replaces PAData wholesale, so the advertisement is appended after it rather than before.
	if !supported.IsZero() {
		a.PAData = append(a.PAData, supported.PAData())
	}

	return a, nil
}

// NewUser2UserTGSReq returns a TGS-REQ suitable for user-to-user authentication (https://tools.ietf.org/html/rfc4120#section-3.7)
func NewUser2UserTGSReq(cname types.PrincipalName, kdcRealm string, c *config.Config, clientTGT Ticket, sessionKey types.EncryptionKey, sname types.PrincipalName, renewal bool, verifyingTGT Ticket) (TGSReq, error) {
	a, err := tgsReq(cname, sname, kdcRealm, renewal, c)
	if err != nil {
		return a, err
	}

	a.ReqBody.AdditionalTickets = []Ticket{verifyingTGT}
	types.SetFlag(&a.ReqBody.KDCOptions, flags.EncTktInSkey)
	err = a.setPAData(clientTGT.Realm, clientTGT, sessionKey)

	return a, err
}

// NewS4U2SelfTGSReq returns a TGS-REQ for a ticket to the service cname itself in the name of user, the protocol
// transition of MS-SFU Section 3.1.5.1.1.
//
// The request names the service as its own server and carries a PA-FOR-USER signed with the session key of the
// service's TGT, and a PA-S4U-X509-USER bound to the request's nonce whose echo in the reply
// TGSRep.VerifyProtocolTransition checks. FORWARDABLE is always asked for: MS-SFU Section 3.2.5.1.2 has the KDC set
// it only for a service trusted to authenticate for delegation, and only a forwardable ticket can be the evidence of a
// constrained delegation request, so asking costs nothing and not asking would make the ticket useless for that.
//
// ASVS v5.0.0-8.3.3: A service gets a ticket in the name of the user, rather than using its own identity for it.
func NewS4U2SelfTGSReq(cname types.PrincipalName, paRealm, kdcRealm string, c *config.Config, tgt Ticket, sessionKey types.EncryptionKey, user types.PrincipalName, userRealm string) (TGSReq, error) {
	pfu := types.NewPAForUser(user, userRealm, sessionKey)

	pa, err := pfu.PAData()
	if err != nil {
		return TGSReq{}, krberror.Errorf(err, krberror.EncodingError, "error marshaling PA-FOR-USER")
	}

	a, err := tgsReq(cname, cname, kdcRealm, false, c)
	if err == nil {
		types.SetFlag(&a.ReqBody.KDCOptions, flags.Forwardable)
		err = a.setPAData(paRealm, tgt, sessionKey)
	}

	if err != nil {
		return a, err
	}

	x509, err := NewPAS4UX509User(a.ReqBody.Nonce, user, userRealm, sessionKey)
	if err != nil {
		return a, krberror.Errorf(err, krberror.EncodingError, "error creating PA-S4U-X509-USER")
	}

	xpa, err := x509.PAData()
	if err != nil {
		return a, krberror.Errorf(err, krberror.EncodingError, "error marshaling PA-S4U-X509-USER")
	}

	a.PAData = append(a.PAData, pa, xpa)

	return a, nil
}

// NewS4U2ProxyTGSReq returns a TGS-REQ for a ticket to sname in the name of the client of evidence, the constrained
// delegation of MS-SFU Section 3.1.5.2.1.
//
// evidence is a forwardable ticket to the service cname, obtained by S4U2Self or presented by the user. It travels
// in additional-tickets under the CNameInAddlTkt option, which tells the KDC that the client of the request is the
// one named inside it. The TGS-REQ authenticator checksum covers the request body, additional tickets included, so
// the evidence is placed before setPAData computes it.
//
// ASVS v5.0.0-8.3.3: The target sees the user and not the service in between, and the KDC decides whether this is
// allowed.
func NewS4U2ProxyTGSReq(cname types.PrincipalName, paRealm, kdcRealm string, c *config.Config, tgt Ticket, sessionKey types.EncryptionKey, sname types.PrincipalName, evidence Ticket) (TGSReq, error) {
	a, err := tgsReq(cname, sname, kdcRealm, false, c)
	if err == nil {
		types.SetFlag(&a.ReqBody.KDCOptions, flags.Forwardable)
		types.SetFlag(&a.ReqBody.KDCOptions, flags.CNameInAddlTkt)
		a.ReqBody.AdditionalTickets = []Ticket{evidence}
		err = a.setPAData(paRealm, tgt, sessionKey)
	}

	return a, err
}

// tgsReq populates the fields for a TGS_REQ.
func tgsReq(cname, sname types.PrincipalName, kdcRealm string, renewal bool, c *config.Config) (TGSReq, error) {
	// UNAVOIDABLE MISS ASVS v5.0.0-11.5.1: A nonce should have at least 128 bits of entropy. This is from a CSPRNG but
	// only has 31 bits, as RFC 4120 has a nonce of 32 bits. The integrity of a reply doesn't depend on it.
	nonce, err := rand.Int(rand.Reader, big.NewInt(math.MaxInt32))
	if err != nil {
		return TGSReq{}, err
	}

	t := time.Now().UTC()

	k := KDCReqFields{
		PVNO:    iana.PVNO,
		MsgType: msgtype.KRB_TGS_REQ,
		ReqBody: KDCReqBody{
			KDCOptions: types.NewKrbFlags(),
			Realm:      kdcRealm,
			SName:      sname,
			// ASVS v5.0.0-7.3.2: A ticket is asked for with a limited lifetime.
			Till:  t.Add(c.LibDefaults.TicketLifetime),
			Nonce: int(nonce.Int64()),
			// ASVS v5.0.0-9.1.2, v5.0.0-11.2.2: The KDC can only choose an encryption type from this configured list.
			EType: c.LibDefaults.DefaultTGSEnctypeIDs,
		},
		Renewal: renewal,
		client:  cname,
	}
	if c.LibDefaults.Forwardable {
		types.SetFlag(&k.ReqBody.KDCOptions, flags.Forwardable)
	}

	if c.LibDefaults.Canonicalize {
		types.SetFlag(&k.ReqBody.KDCOptions, flags.Canonicalize)
	}

	if c.LibDefaults.Proxiable {
		types.SetFlag(&k.ReqBody.KDCOptions, flags.Proxiable)
	}

	if c.LibDefaults.RenewLifetime > time.Duration(0) {
		types.SetFlag(&k.ReqBody.KDCOptions, flags.Renewable)
		k.ReqBody.RTime = t.Add(c.LibDefaults.RenewLifetime)
	}

	if !c.LibDefaults.NoAddresses {
		ha, err := types.LocalHostAddresses()
		if err != nil {
			return TGSReq{}, fmt.Errorf("could not get local addresses: %w", err)
		}

		ha = append(ha, types.HostAddressesFromNetIPs(c.LibDefaults.ExtraAddresses)...)
		k.ReqBody.Addresses = ha
	}

	if renewal {
		types.SetFlag(&k.ReqBody.KDCOptions, flags.Renew)
		types.SetFlag(&k.ReqBody.KDCOptions, flags.Renewable)
	}

	return TGSReq{
		k,
	}, nil
}

// clientName returns the name of the client that makes the request.
func (k *TGSReq) clientName() types.PrincipalName {
	if len(k.client.NameString) > 0 {
		return k.client
	}

	return k.ReqBody.CName
}

func (k *TGSReq) setPAData(paRealm string, tgt Ticket, sessionKey types.EncryptionKey) error {
	// Marshal the request and calculate checksum.
	b, err := k.ReqBody.Marshal()
	if err != nil {
		return krberror.Errorf(err, krberror.EncodingError, "error marshaling TGS_REQ body")
	}

	etype, err := crypto.GetEType(sessionKey.KeyType)
	if err != nil {
		return krberror.Errorf(err, krberror.EncryptingError, "error getting etype to encrypt authenticator")
	}

	// ASVS v5.0.0-4.1.5: The request has a keyed checksum of its own, so it cannot be changed on the way.
	cb, err := etype.GetChecksumHash(sessionKey.KeyValue, b, keyusage.TGS_REQ_PA_TGS_REQ_AP_REQ_AUTHENTICATOR_CHKSUM)
	if err != nil {
		return krberror.Errorf(err, krberror.ChksumError, "error getting etype checksum hash")
	}

	// Form PAData for TGS_REQ
	// Create authenticator.
	auth, err := types.NewAuthenticator(paRealm, k.clientName())
	if err != nil {
		return krberror.Errorf(err, krberror.KRBMsgError, "error generating new authenticator")
	}

	auth.Cksum = types.Checksum{
		CksumType: etype.GetHashID(),
		Checksum:  cb,
	}
	// Create AP_REQ.
	apReq, err := newAPReqPATGSReq(tgt, sessionKey, auth)
	if err != nil {
		return krberror.Errorf(err, krberror.KRBMsgError, "error generating new AP_REQ")
	}

	apb, err := apReq.Marshal()
	if err != nil {
		return krberror.Errorf(err, krberror.EncodingError, "error marshaling AP_REQ for pre-authentication data")
	}

	k.PAData = types.PADataSequence{
		types.PAData{
			PADataType:  patype.PA_TGS_REQ,
			PADataValue: apb,
		},
	}

	return nil
}

// Unmarshal bytes b into the ASReq struct.
//
// ASVS v5.0.0-1.5.2: Untrusted data is only decoded to this fixed type.
func (k *ASReq) Unmarshal(b []byte) error {
	var m marshalKDCReq

	_, err := asn1.UnmarshalWithParams(b, &m, fmt.Sprintf("application,explicit,tag:%v", asn1apptag.ASREQ))
	if err != nil {
		return krberror.Errorf(err, krberror.EncodingError, "error unmarshalling AS_REQ")
	}

	expectedMsgType := msgtype.KRB_AS_REQ
	// ASVS v5.0.0-9.2.2: A message of another type is refused.
	if m.MsgType != expectedMsgType {
		return krberror.NewErrorf(krberror.KRBMsgError, "message ID does not indicate a AS_REQ. Expected: %v; Actual: %v", expectedMsgType, m.MsgType)
	}

	var reqb KDCReqBody

	err = reqb.Unmarshal(m.ReqBody.Bytes)
	if err != nil {
		return krberror.Errorf(err, krberror.EncodingError, "error processing AS_REQ body")
	}

	k.MsgType = m.MsgType
	k.PAData = m.PAData
	k.PVNO = m.PVNO
	k.ReqBody = reqb

	return nil
}

// Unmarshal bytes b into the TGSReq struct.
//
// ASVS v5.0.0-1.5.2: Untrusted data is only decoded to this fixed type.
func (k *TGSReq) Unmarshal(b []byte) error {
	var m marshalKDCReq

	_, err := asn1.UnmarshalWithParams(b, &m, fmt.Sprintf("application,explicit,tag:%v", asn1apptag.TGSREQ))
	if err != nil {
		return krberror.Errorf(err, krberror.EncodingError, "error unmarshalling TGS_REQ")
	}

	expectedMsgType := msgtype.KRB_TGS_REQ
	// ASVS v5.0.0-9.2.2: A message of another type is refused.
	if m.MsgType != expectedMsgType {
		return krberror.NewErrorf(krberror.KRBMsgError, "message ID does not indicate a TGS_REQ. Expected: %v; Actual: %v", expectedMsgType, m.MsgType)
	}

	var reqb KDCReqBody

	err = reqb.Unmarshal(m.ReqBody.Bytes)
	if err != nil {
		return krberror.Errorf(err, krberror.EncodingError, "error processing TGS_REQ body")
	}

	k.MsgType = m.MsgType
	k.PAData = m.PAData
	k.PVNO = m.PVNO
	k.ReqBody = reqb
	k.client = types.PrincipalName{}

	return nil
}

// Unmarshal bytes b into the KRB_KDC_REQ body struct.
//
// ASVS v5.0.0-1.5.2: Untrusted data is only decoded to this fixed type.
func (k *KDCReqBody) Unmarshal(b []byte) error {
	var m marshalKDCReqBody

	_, err := asn1.Unmarshal(b, &m, asn1.WithUnmarshalAllowTypeGeneralString(true))
	if err != nil {
		return krberror.Errorf(err, krberror.EncodingError, "error unmarshalling KDC_REQ body")
	}

	// RFC 4120 Section 5.2.8 numbers the bits from the start of the string, so what a string shorter than 32 bits
	// leaves out are the bits at its end, "implicitly considered to be 0".
	k.KDCOptions = m.KDCOptions
	if n := len(k.KDCOptions.Bytes); n < 4 {
		k.KDCOptions.Bytes = append(k.KDCOptions.Bytes[:n:n], make([]byte, 4-n)...)
		k.KDCOptions.BitLength = len(k.KDCOptions.Bytes) * 8
	}

	k.CName = m.CName
	k.Realm = m.Realm
	k.SName = m.SName
	k.From = m.From
	k.Till = m.Till
	k.RTime = m.RTime
	k.Nonce = m.Nonce
	k.EType = m.EType
	k.Addresses = m.Addresses

	k.EncAuthData = m.EncAuthData
	if len(m.AdditionalTickets.Bytes) > 0 {
		k.AdditionalTickets, err = unmarshalTicketsSequence(m.AdditionalTickets)
		if err != nil {
			return krberror.Errorf(err, krberror.EncodingError, "error unmarshalling additional tickets")
		}
	}

	return nil
}

// omitEmpty returns nil for an empty sequence, so that an optional one is left out. RFC 4120 Section 5.1.3:
// "Implementations SHOULD NOT send empty SEQUENCE OF encodings that are marked OPTIONAL",
// https://www.rfc-editor.org/rfc/rfc4120#section-5.1.3
func omitEmpty[S ~[]E, E any](s S) S {
	if len(s) == 0 {
		return nil
	}

	return s
}

// Marshal ASReq struct.
func (k *ASReq) Marshal() ([]byte, error) {
	m := marshalKDCReq{
		PVNO:    k.PVNO,
		MsgType: k.MsgType,
		PAData:  omitEmpty(k.PAData),
	}

	b, err := k.ReqBody.Marshal()
	if err != nil {
		var mk []byte
		return mk, err
	}

	m.ReqBody = asn1.RawValue{
		Class:      asn1.ClassContextSpecific,
		IsCompound: true,
		Tag:        4,
		Bytes:      b,
	}

	mk, err := asn1tools.Marshal(m)
	if err != nil {
		return mk, krberror.Errorf(err, krberror.EncodingError, "error marshaling AS_REQ")
	}

	mk = asn1tools.AddASNAppTag(mk, asn1apptag.ASREQ)

	return mk, nil
}

// Marshal TGSReq struct.
func (k *TGSReq) Marshal() ([]byte, error) {
	m := marshalKDCReq{
		PVNO:    k.PVNO,
		MsgType: k.MsgType,
		PAData:  omitEmpty(k.PAData),
	}

	b, err := k.ReqBody.Marshal()
	if err != nil {
		var mk []byte
		return mk, err
	}

	m.ReqBody = asn1.RawValue{
		Class:      asn1.ClassContextSpecific,
		IsCompound: true,
		Tag:        4,
		Bytes:      b,
	}

	mk, err := asn1tools.Marshal(m)
	if err != nil {
		return mk, krberror.Errorf(err, krberror.EncodingError, "error marshaling AS_REQ")
	}

	mk = asn1tools.AddASNAppTag(mk, asn1apptag.TGSREQ)

	return mk, nil
}

// Marshal KRB_KDC_REQ body struct.
func (k *KDCReqBody) Marshal() ([]byte, error) {
	var b []byte

	m := marshalKDCReqBody{
		KDCOptions:  k.KDCOptions,
		CName:       k.CName,
		Realm:       k.Realm,
		SName:       k.SName,
		From:        k.From,
		Till:        k.Till,
		RTime:       k.RTime,
		Nonce:       k.Nonce,
		EType:       k.EType,
		Addresses:   omitEmpty(k.Addresses),
		EncAuthData: k.EncAuthData,
	}

	rawtkts, err := MarshalTicketSequence(k.AdditionalTickets)
	if err != nil {
		return b, krberror.Errorf(err, krberror.EncodingError, "error in marshaling KDC request body additional tickets")
	}
	// The asn1.rawValue needs the tag setting on it for where it is in the KDCReqBody.
	rawtkts.Tag = 11
	if len(rawtkts.Bytes) > 0 {
		m.AdditionalTickets = rawtkts
	}

	b, err = asn1tools.Marshal(m)
	if err != nil {
		return b, krberror.Errorf(err, krberror.EncodingError, "error in marshaling KDC request body")
	}

	return b, nil
}
