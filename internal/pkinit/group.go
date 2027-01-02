// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package pkinit

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"

	"github.com/go-krb5/krb5/internal/modp"
)

// Group is a group for the key exchange.
type Group int

// The groups.
//
// RFC4556 §3.2.1 (MUST / FULL): the MODP groups 2 and 14 are supported.
// RFC4556 §3.2.1 (SHOULD / FULL): the MODP group 16 is supported.
// RFC5349 §6 (MUST / FULL): the curves P-256 and P-384 are supported, and P-521 as well.
const (
	MODP1024 Group = iota + 1
	MODP2048
	MODP4096
	P256
	P384
	P521
)

// An agreement is the private key of the client for one exchange.
type agreement interface {
	algorithm() (pkix.AlgorithmIdentifier, error)
	public() ([]byte, error)
	sharedSecret(peer []byte) ([]byte, error)
}

type finiteField struct {
	group *modp.Group
	key   *modp.PrivateKey
}

type ellipticCurve struct {
	oid asn1.ObjectIdentifier
	key *ecdh.PrivateKey
}

var curves = map[Group]struct {
	curve ecdh.Curve
	oid   asn1.ObjectIdentifier
}{
	P256: {ecdh.P256(), asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}},
	P384: {ecdh.P384(), asn1.ObjectIdentifier{1, 3, 132, 0, 34}},
	P521: {ecdh.P521(), asn1.ObjectIdentifier{1, 3, 132, 0, 35}},
}

var finiteFields = map[Group]func() *modp.Group{
	MODP1024: modp.Group2,
	MODP2048: modp.Group14,
	MODP4096: modp.Group16,
}

// RFC4556 §4 (MUST / FULL): the private key is as strong as the group, and is used for one exchange only.
// ASVS v5.0.0-11.6.2 (L3 / PARTIAL): the key exchange has forward secrecy. The group with 1024 bits is too weak, and is
// only used when it is asked for.
func (g Group) generate() (agreement, error) {
	if group, ok := finiteFields[g]; ok {
		key, err := group().GenerateKey()

		return finiteField{group: group(), key: key}, err
	}

	if c, ok := curves[g]; ok {
		key, err := c.curve.GenerateKey(rand.Reader)

		return ellipticCurve{oid: c.oid, key: key}, err
	}

	return nil, fmt.Errorf("there is no key exchange group %d", g)
}

// The prime decides which of the groups it is, since all of them have the generator 2.
func groupOf(id pkix.AlgorithmIdentifier) (Group, bool) {
	if id.Algorithm.Equal(oidECPublicKey) {
		var oid asn1.ObjectIdentifier

		if unmarshal(id.Parameters.FullBytes, &oid) != nil {
			return 0, false
		}

		for g, c := range curves {
			if c.oid.Equal(oid) {
				return g, true
			}
		}

		return 0, false
	}

	// The number q is not always there, although RFC 3279 requires it.
	var params struct{ P, G *big.Int }

	if !id.Algorithm.Equal(oidDHPublicNumber) || unmarshal(id.Parameters.FullBytes, &params) != nil {
		return 0, false
	}

	for g, group := range finiteFields {
		if bytes.Equal(params.P.Bytes(), group().Prime()) && params.G.Cmp(big.NewInt(2)) == 0 {
			return g, true
		}
	}

	return 0, false
}

func (f finiteField) algorithm() (pkix.AlgorithmIdentifier, error) {
	p := new(big.Int).SetBytes(f.group.Prime())

	// As p is a safe prime, q is (p-1)/2.
	params, err := asn1.Marshal(domainParameters{P: p, G: big.NewInt(2), Q: new(big.Int).Rsh(p, 1)})

	return pkix.AlgorithmIdentifier{Algorithm: oidDHPublicNumber, Parameters: asn1.RawValue{FullBytes: params}}, err
}

func (f finiteField) public() ([]byte, error) {
	return asn1.Marshal(new(big.Int).SetBytes(f.key.PublicKey()))
}

// RFC4556 §3.2.3.1 (MUST / FULL): the shared secret is padded with leading zeros to the size of the modulus.
func (f finiteField) sharedSecret(peer []byte) ([]byte, error) {
	var y *big.Int

	if err := unmarshal(peer, &y); err != nil {
		return nil, err
	}

	if y.Sign() <= 0 {
		return nil, modp.ErrInvalidPublicKey
	}

	return f.key.SharedSecret(y.Bytes())
}

// RFC5349 §4 (MUST / FULL): the client sends its public key with the named curve. Only the groups that it is configured
// with are used, whatever the KDC lists in an error.
func (e ellipticCurve) algorithm() (pkix.AlgorithmIdentifier, error) {
	params, err := asn1.Marshal(e.oid)

	return pkix.AlgorithmIdentifier{Algorithm: oidECPublicKey, Parameters: asn1.RawValue{FullBytes: params}}, err
}

func (e ellipticCurve) public() ([]byte, error) { return e.key.PublicKey().Bytes(), nil }

// RFC5349 §7 (INFO / FULL): a public key that is not a point on the curve is refused, and the private key is only used
// once.
func (e ellipticCurve) sharedSecret(peer []byte) ([]byte, error) {
	public, err := e.key.Curve().NewPublicKey(peer)
	if err != nil {
		return nil, fmt.Errorf("the public key of the KDC is invalid: %w", err)
	}

	// The x-coordinate.
	return e.key.ECDH(public)
}
