// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package modp

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
)

// Group is a MODP group, whose generator is 2.
type Group struct {
	prime   string
	modulus func() *modulus
}

var (
	group2  = newGroup(prime2)
	group14 = newGroup(prime14)
	group16 = newGroup(prime16)
)

// Group2 returns the group with 1024 bits of RFC 2409 Section 6.2. It is too weak for new deployments:
// https://www.rfc-editor.org/rfc/rfc2409#section-6.2
//
// RFC4556 §3.2.1 (MUST / PARTIAL): the MODP groups 2 and 14 are implemented. Nothing uses them yet.
func Group2() *Group { return group2 }

// Group14 returns the group with 2048 bits of RFC 3526 Section 3: https://www.rfc-editor.org/rfc/rfc3526#section-3
func Group14() *Group { return group14 }

// Group16 returns the group with 4096 bits of RFC 3526 Section 5: https://www.rfc-editor.org/rfc/rfc3526#section-5
//
// RFC4556 §3.2.1 (SHOULD / PARTIAL): the MODP group 16 is implemented. Nothing uses it yet.
func Group16() *Group { return group16 }

func newGroup(prime string) *Group {
	g := &Group{prime: prime}
	g.modulus = sync.OnceValue(func() *modulus { return newModulus(g.Prime()) })

	return g
}

// Prime returns the modulus in big-endian order.
func (g *Group) Prime() []byte {
	b, err := hex.DecodeString(g.prime)
	if err != nil {
		panic(err)
	}

	return b
}

// Size returns the number of octets of the modulus, a public key and a shared secret.
func (g *Group) Size() int { return len(g.prime) / 2 }

// PrivateKey is a key for one exchange.
type PrivateKey struct {
	group    *Group
	exponent []byte
	public   []byte
}

// GenerateKey returns a new private key of the group.
func (g *Group) GenerateKey() (*PrivateKey, error) {
	// RFC4556 §4 (MUST / PARTIAL): the exponent has 512 random bits, twice those of the longest key that is derived. There
	// is no policy for certificate authorities, as nothing uses these groups yet.
	// ASVS v5.0.0-11.5.1 (L2 / FULL): the exponent is from crypto/rand.
	exponent := make([]byte, exponentSize)
	if _, err := rand.Read(exponent); err != nil {
		return nil, fmt.Errorf("error generating the Diffie-Hellman exponent: %w", err)
	}

	return g.privateKey(exponent), nil
}

func (g *Group) privateKey(exponent []byte) *PrivateKey {
	m := g.modulus()

	generator := make([]uint64, len(m.p))
	generator[0] = 2

	return &PrivateKey{group: g, exponent: exponent, public: octets(m.exponentiate(generator, exponent))}
}

// PublicKey returns the public key in big-endian order, with the size of the modulus.
func (k *PrivateKey) PublicKey() []byte { return append([]byte(nil), k.public...) }

// SharedSecret returns the secret that is shared with the owner of the public key, which is in big-endian order and can
// have leading zeros or not.
//
// RFC4556 §3.2.3.1 (MUST / PARTIAL): the shared secret is padded with leading zeros to the size of the modulus. No reply key
// is derived from it yet.
func (k *PrivateKey) SharedSecret(public []byte) ([]byte, error) {
	m := k.group.modulus()

	peer, ok := m.element(public)
	if !ok {
		return nil, ErrInvalidPublicKey
	}

	return octets(m.exponentiate(peer, k.exponent)), nil
}

// A public key is public, so these checks can take any time.
func (m *modulus) element(b []byte) ([]uint64, bool) {
	for len(b) > 0 && b[0] == 0 {
		b = b[1:]
	}

	size := 8 * len(m.p)
	if len(b) == 0 || len(b) > size {
		return nil, false
	}

	padded := make([]byte, size)
	copy(padded[size-len(b):], b)

	x := limbs(padded)

	// ASVS v5.0.0-2.2.1 (L1 / FULL): 0, 1, p-1 and anything above p-1 are refused. The groups have no other small
	// subgroups, as p is a safe prime.
	low := append([]uint64(nil), x...)
	two := make([]uint64, len(x))
	two[0] = 2

	if subtract(low, x, two) == 1 {
		return nil, false
	}

	// That x - 2 is below p - 3 means that x is below p - 1.
	limit := append([]uint64(nil), m.p...)
	limit[0] -= 3

	return x, subtract(make([]uint64, len(x)), low, limit) == 1
}
