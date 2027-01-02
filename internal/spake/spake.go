// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package spake

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"

	"github.com/go-krb5/x/edwards25519"
	"github.com/go-krb5/x/encoding/asn1"

	"github.com/go-krb5/krb5/asn1tools"
	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/types"
)

// Groups returns the groups with these names, in the same order, without those that this package doesn't have.
func Groups(names []string) []Group {
	var groups []Group

	for _, name := range names {
		if strings.EqualFold(name, nameEdwards25519) && !slices.Contains(groups, Edwards25519) {
			groups = append(groups, Edwards25519)
		}
	}

	return groups
}

// NewSupport returns the message that has the groups of the client, with the preferred one first.
//
// RFC9588 §4.2 (MUST / FULL): the message of the second pass has the groups of the client.
func NewSupport(groups []Group) ([]byte, error) {
	s := support{}
	for _, g := range groups {
		s.Groups = append(s.Groups, int32(g))
	}

	return marshalChoice(tagSupport, s)
}

// ParseChallenge reads the message that has the public key of the KDC. Its group can be one that this package doesn't
// have.
func ParseChallenge(b []byte) (Challenge, error) {
	var (
		choice asn1.RawValue
		c      challenge
	)

	// ASVS v5.0.0-2.2.1 (L1 / FULL): anything else than one complete challenge is refused.
	// RFC9588 §4.4 (MUST / FULL): encdata of the KDC ends the login, as no second factor here has another round trip.
	rest, err := asn1.Unmarshal(b, &choice)
	if err != nil {
		return Challenge{}, fmt.Errorf("error unmarshaling the SPAKE message: %w", err)
	}

	if len(rest) > 0 || choice.Class != asn1.ClassContextSpecific || choice.Tag != tagChallenge {
		return Challenge{}, errNotChallenge
	}

	if rest, err = asn1.Unmarshal(choice.Bytes, &c); err != nil {
		return Challenge{}, fmt.Errorf("error unmarshaling the SPAKE challenge: %w", err)
	}

	if len(rest) > 0 {
		return Challenge{}, errNotChallenge
	}

	return Challenge{Group: Group(c.Group), publicKey: c.PublicKey, factors: c.Factors, encoded: b}, nil
}

// Respond returns the message that answers the challenge, and the key of the reply to it. The key is the initial reply
// key, which is the long-term key of the client. The support is the message that the challenge answers, or nil if the
// KDC has sent the challenge without one. The body is that of the request with the response.
func (c Challenge) Respond(key types.EncryptionKey, support, body []byte) (message []byte, replyKey types.EncryptionKey, err error) {
	// RFC9588 §5 (MUST / FULL): a scalar is only used for one response.
	// RFC9588 §10.1 (MUST / FULL): the scalar is uniform, from 64 random octets, and is not used again.
	// ASVS v5.0.0-11.5.1 (L2 / FULL): the scalar is from crypto/rand.
	seed := make([]byte, 2*multiplierSize)
	_, _ = rand.Read(seed)

	y, err := new(edwards25519.Scalar).SetUniformBytes(seed)
	if err != nil {
		return nil, replyKey, err
	}

	return c.respond(key, support, body, y)
}

// The private scalar of the client is 8*y. See [edwards25519.Point.MultByCofactor].
func (c Challenge) respond(key types.EncryptionKey, support, body []byte, y *edwards25519.Scalar) (message []byte, replyKey types.EncryptionKey, err error) {
	// RFC9588 §8 (MUST / FULL): SF-NONE is the only second factor here, and has no data.
	// RFC9588 §4.3 (MUST / FULL): a second factor is only sent if the challenge lists it.
	if !slices.ContainsFunc(c.factors, func(f secondFactor) bool { return f.Type == factorNone }) {
		return nil, replyKey, errSecondFactor
	}

	prf, w, err := secret(key)
	if err != nil {
		return nil, replyKey, err
	}

	public, shared, err := exchange(w, y, c.publicKey)
	if err != nil {
		return nil, replyKey, err
	}

	// RFC9588 §6 (INFO / FULL): the transcript has the messages of both sides as they were sent, and then the public
	// key of the client.
	transcript := update(make([]byte, sha256.Size), support, c.encoded)
	transcript = update(transcript, public)

	d := derivation{key: key, input: slices.Concat(prf, shared, transcript, body)}

	factorKey, err := d.derive(keyFactor)
	if err != nil {
		return nil, replyKey, err
	}

	factor, err := asn1tools.Marshal(secondFactor{Type: factorNone})
	if err != nil {
		return nil, replyKey, err
	}

	ed, err := crypto.GetEncryptedData(factor, factorKey, keyusage.KEY_USAGE_SPAKE, 0)
	if err != nil {
		return nil, replyKey, fmt.Errorf("error encrypting the second factor: %w", err)
	}

	if message, err = marshalChoice(tagResponse, response{PublicKey: public, Factor: ed}); err != nil {
		return nil, replyKey, err
	}

	// RFC9588 §4.5 (MUST / FULL): the key of the reply is K'[0], and all keys are derived from the initial reply key.
	replyKey, err = d.derive(keyReply)

	return message, replyKey, err
}

func secret(key types.EncryptionKey) (prf []byte, w *edwards25519.Scalar, err error) {
	// RFC9588 §5 (MUST / FULL): w is made from the initial reply key with PRF+ and the number of the group.
	if prf, err = crypto.PRFPlus(key, binary.BigEndian.AppendUint32([]byte(pepperSecret), uint32(Edwards25519)), multiplierSize); err != nil {
		return nil, nil, fmt.Errorf("error deriving the SPAKE secret: %w", err)
	}

	// RFC9588 §10.3 (MUST / FULL): w is reduced modulo the order of the group, and that and all multiplications take
	// constant time.
	// ASVS v5.0.0-11.2.4 (L3 / FULL): nothing that is done with w depends on its value.
	w, err = new(edwards25519.Scalar).SetUniformBytes(append(slices.Clip(prf), make([]byte, multiplierSize)...))

	return prf, w, err
}

func exchange(w, y *edwards25519.Scalar, peer []byte) (public, shared []byte, err error) {
	// RFC9588 §10.1 (MUST / FULL): a public key that isn't a point of the curve is refused.
	t, err := new(edwards25519.Point).SetBytes(peer)
	if err != nil {
		return nil, nil, fmt.Errorf("the public key of the KDC is not valid: %w", err)
	}

	m, err := new(edwards25519.Point).SetBytes([]byte(constantM))
	if err != nil {
		return nil, nil, err
	}

	n, err := new(edwards25519.Point).SetBytes([]byte(constantN))
	if err != nil {
		return nil, nil, err
	}

	// RFC9588 §4.3 (MUST / FULL): the scalar is a multiple of the cofactor 8, which the points are multiplied with, as
	// a reduced scalar can't be one. The public key is S=y*P+w*N, and the shared element K=y*(T-w*M).
	s := new(edwards25519.Point).ScalarBaseMult(y)
	s.MultByCofactor(s).Add(s, n.ScalarMult(w, n))

	k := t.Subtract(t, m.ScalarMult(w, m))
	k.ScalarMult(y, k.MultByCofactor(k))

	return s.Bytes(), k.Bytes(), nil
}

func update(transcript []byte, input ...[]byte) []byte {
	h := sha256.New()
	h.Write(transcript)

	for _, b := range input {
		h.Write(b)
	}

	return h.Sum(nil)
}

type derivation struct {
	key types.EncryptionKey

	// The PRF+ output, the shared element, the transcript hash and the body of the request.
	input []byte
}

// RFC9588 §7 (MUST / FULL): the shared element is only used here. The body is the inner one with FAST.
func (d derivation) derive(n uint32) (types.EncryptionKey, error) {
	et, err := crypto.GetEType(d.key.KeyType)
	if err != nil {
		return types.EncryptionKey{}, fmt.Errorf("error getting encryption type: %w", err)
	}

	prefix := binary.BigEndian.AppendUint32([]byte(pepperKey), uint32(Edwards25519))
	prefix = binary.BigEndian.AppendUint32(prefix, uint32(d.key.KeyType)) //nolint:gosec // G115: in two's complement.
	counter := binary.BigEndian.AppendUint32(nil, n)

	size := et.GetKeySeedBitLength() / 8

	var seed []byte

	for block := byte(1); len(seed) < size; block++ {
		h := sha256.New()
		h.Write(prefix)
		h.Write(d.input)
		h.Write(counter)
		h.Write([]byte{block})

		seed = h.Sum(seed)
	}

	intermediate := types.EncryptionKey{KeyType: d.key.KeyType, KeyValue: et.RandomToKey(seed[:size])}

	return crypto.CombineKeys(d.key, intermediate, pepperReplyKey, pepperIntermediate)
}
