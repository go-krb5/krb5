// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package pkinit

import (
	"crypto/sha1" //nolint:gosec // G505: paChecksum is always SHA-1.
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/go-krb5/krb5/iana/patype"
	"github.com/go-krb5/krb5/internal/cms"
	"github.com/go-krb5/krb5/types"
)

// Request is a request of the client that waits for its reply.
type Request struct {
	agreement agreement
	nonce     int64
}

// NewRequest returns the PA-PK-AS-REQ for a request with the given KDC-REQ-BODY and its nonce. The token is the one that the
// KDC gave, or nil. The checksum2 is for a KDC that doesn't accept SHA-1.
func NewRequest(signer *cms.Signer, group Group, body []byte, nonce int, token []byte, checksum2 bool) (*Request, types.PAData, error) {
	r, pack, err := newAuthPack(group, body, nonce, token, checksum2)
	if err != nil {
		return nil, types.PAData{}, fmt.Errorf("error creating the PKINIT request: %w", err)
	}

	// RFC4556 §3.2.1 (MAY / PARTIAL): of the optional fields only the key and supportedCMSTypes are sent. Without
	// trustedCertifiers the KDC has no hint about which of its certificates the client trusts.
	// RFC4556 §3.2.1 (MUST / PARTIAL): the AuthPack is signed by one signer. It has the checksum of the request, and never a
	// DH nonce, as keys are not reused.
	signed, err := cms.Sign(oidAuthData, pack, signer)
	if err != nil {
		return nil, types.PAData{}, err
	}

	b, err := asn1.Marshal(paPKASReq{SignedAuthPack: signed})
	if err != nil {
		return nil, types.PAData{}, err
	}

	return r, types.PAData{PADataType: patype.PA_PK_AS_REQ, PADataValue: b}, nil
}

func newAuthPack(group Group, body []byte, nonce int, token []byte, withChecksum2 bool) (*Request, []byte, error) {
	key, err := group.generate()
	if err != nil {
		return nil, nil, err
	}

	algorithm, err := key.algorithm()
	if err != nil {
		return nil, nil, err
	}

	public, err := key.public()
	if err != nil {
		return nil, nil, err
	}

	// The nonce is that of the request. RFC 4556 allows another one, but the KDC of MIT krb5 always returns this one.
	r := &Request{agreement: key, nonce: int64(nonce)}

	offered := make([]kdfAlgorithmID, len(kdfs))
	for i, k := range kdfs {
		offered[i].ID = k.oid
	}

	now := time.Now().UTC()
	sum := sha1.Sum(body) //nolint:gosec // G401: paChecksum is always SHA-1.

	// RFC5754 §2 (MUST / FULL): the identifiers of SHA-2 are sent without parameters, and accepted with and without them.
	var sum2 checksum2

	if withChecksum2 {
		sum := sha256.Sum256(body)
		sum2 = checksum2{Checksum: sum[:], Algorithm: pkix.AlgorithmIdentifier{Algorithm: oidSHA256}}
	}

	// RFC8636 §3 (INFO / FULL): paChecksum is made with SHA-1.
	// RFC8070 §2.3 (MUST / FULL): the token is copied as it is.
	// RFC8070 §4 (MUST / FULL): the token is there if the KDC has sent one.
	pack, err := asn1.Marshal(authPack{
		PKAuthenticator: pkAuthenticator{
			Cusec: now.Nanosecond() / 1000, CTime: now.Truncate(time.Second), Nonce: r.nonce, PAChecksum: sum[:], FreshnessToken: token,
			PAChecksum2: sum2,
		},
		ClientPublicValue: subjectPublicKeyInfo{Algorithm: algorithm, PublicKey: asn1.BitString{Bytes: public, BitLength: 8 * len(public)}},
		SupportedCMSTypes: supportedCMSTypes,
		SupportedKDFs:     offered,
	})

	return r, pack, err
}

// Reply is what the key of the reply depends on.
type Reply struct {
	// PAData is the value of the PA-PK-AS-REP.
	PAData []byte

	// EType is the encryption type of the reply key.
	EType int32

	// ASReq is the request as it was sent, with FAST if there was any.
	ASReq []byte

	// Realm, CName and SName are those of the request.
	Realm        string
	CName, SName types.PrincipalName
}

// ReplyKey verifies that the reply is from the KDC of the realm, and returns the reply key.
func (r *Request) ReplyKey(policy Policy, rep Reply) (types.EncryptionKey, error) {
	info, err := unmarshalReply(rep.PAData)
	if err != nil {
		return types.EncryptionKey{}, err
	}

	public, err := r.verify(policy, info, rep.Realm)
	if err != nil {
		return types.EncryptionKey{}, err
	}

	secret, err := r.agreement.sharedSecret(public)
	if err != nil {
		return types.EncryptionKey{}, err
	}

	if len(info.KDF.ID) == 0 {
		// RFC8636 §7 (MUST / FULL): without a choice of the KDC its key derivation is that of RFC 4556, which the policy can
		// refuse.
		// RFC8636 §9 (INFO / PARTIAL): the policy can refuse a missing choice. By default it doesn't, as Active Directory
		// makes none.
		if policy.RequireKDF {
			return types.EncryptionKey{}, ErrOldKeyDerivation
		}

		return octetStringToKey(secret, rep.EType)
	}

	i := slices.IndexFunc(kdfs, func(k kdf) bool { return k.oid.Equal(info.KDF.ID) })
	if i < 0 {
		return types.EncryptionKey{}, fmt.Errorf("the KDC has chosen the key derivation function %s, which was not offered", info.KDF.ID)
	}

	// RFC 8636 Section 6 has the client as in the AS-REQ, where the realm is that of the KDC. MIT krb5 takes that of the
	// principal, as RFC 8062 Section 4.1 has it for the reply.
	crealm := rep.Realm
	if rep.CName.IsAnonymous() {
		crealm = types.AnonymousRealm
	}

	return kdfs[i].key(secret, rep.EType, exchange{
		client: krb5PrincipalName{Realm: crealm, Name: rep.CName},
		server: krb5PrincipalName{Realm: rep.Realm, Name: rep.SName},
		asReq:  rep.ASReq, pkASRep: rep.PAData,
	})
}

func unmarshalReply(b []byte) (info dhRepInfo, err error) {
	var choice asn1.RawValue

	if err = unmarshal(b, &choice); err != nil {
		return info, err
	}

	switch {
	case choice.Class == asn1.ClassContextSpecific && choice.Tag == tagDHInfo:
		return info, unmarshal(choice.Bytes, &info)
	case choice.Class == asn1.ClassContextSpecific && choice.Tag == tagEncKeyPack:
		// RFC4556 §3.2.3.2 (MUST / NONE): a reply with public key encryption is refused, as the client has asked for
		// Diffie-Hellman.
		return info, errors.New("the KDC has encrypted the reply key with a public key, rather than with Diffie-Hellman")
	default:
		return info, fmt.Errorf("%w: it has the unknown alternative %d", errMalformed, choice.Tag)
	}
}

// Returns the public key of the KDC.
func (r *Request) verify(policy Policy, info dhRepInfo, realm string) ([]byte, error) {
	signed, err := cms.Parse(info.DHSignedData)
	if err != nil {
		return nil, err
	}

	if !signed.ContentType.Equal(oidDHKeyData) {
		return nil, fmt.Errorf("%w: the signed content has the type %s", errMalformed, signed.ContentType)
	}

	// RFC4556 §3.2.4 (MUST / FULL): the signature of the KDC is verified.
	// RFC4556 §3.1.1 (MUST / PARTIAL): sha-1WithRSAEncryption is only accepted when the policy allows SHA-1.
	cert, err := signed.Verify(policy.AllowSHA1)
	if err != nil {
		return nil, err
	}

	now := time.Now()

	chains, err := policy.verifyCertificate(cert, signed.Certificates, realm, now)
	if err != nil {
		return nil, err
	}

	var key kdcDHKeyInfo

	if err = unmarshal(signed.Content, &key); err != nil {
		return nil, err
	}

	// RFC4556 §3.2.3.1 (MUST / FULL): the nonce has to be that of the request, so that an old reply can't be used again. A key
	// that the KDC reuses is refused, as the client did not allow it, and so is one that has expired.
	// ASVS v5.0.0-2.2.3 (L2 / FULL): the reply has to be for this request.
	if key.Nonce != r.nonce || len(info.ServerDHNonce) > 0 {
		return nil, errors.New("the key of the KDC was not made for this request")
	}

	if !key.DHKeyExpiration.IsZero() && now.After(key.DHKeyExpiration) {
		return nil, errors.New("the key of the KDC has expired")
	}

	if key.PublicKey.BitLength%8 != 0 {
		return nil, fmt.Errorf("%w: the public key has %d bits", errMalformed, key.PublicKey.BitLength)
	}

	// This can use the network, so it is last. An old reply, or one of somebody else, never gets here.
	if err = policy.verifyChains(chains); err != nil {
		return nil, err
	}

	return key.PublicKey.Bytes, nil
}

// SelectGroup returns the first group in the TD-DH-PARAMETERS of the KDC that the client accepts.
//
// RFC4556 §3.2.2 (SHOULD / FULL): the client tries again with the first of the groups that it accepts as well.
// RFC5349 §7 (INFO / FULL): nobody authenticates the list, so it can only choose between the groups of the client.
// ASVS v5.0.0-11.2.2 (L2 / PARTIAL): the groups can be configured, but the key derivation and the checksum of the request
// are those of the specifications.
func SelectGroup(params []byte, accepted []Group) (Group, bool) {
	var offered []pkix.AlgorithmIdentifier

	if unmarshal(params, &offered) != nil {
		return 0, false
	}

	for _, id := range offered {
		if g, ok := groupOf(id); ok && slices.Contains(accepted, g) {
			return g, true
		}
	}

	return 0, false
}
