// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package rfc3961

import (
	"bytes"
	"errors"

	"github.com/go-krb5/krb5/crypto/etype"
)

// DeriveRandom implements the RFC 3961 defined function: DR(Key, Constant) = k-truncate(E(Key, Constant, initial-cipher-state)).
//
// key: base key or protocol key. Likely to be a key from a keytab file.
//
// usage: a constant.
//
// n: block size in bits (not bytes) - note if you use something like aes.BlockSize this is in bytes.
//
// k: key length / key seed length in bits. Eg. for AES256 this value is 256.
//
// e: the encryption etype function to use.
//
// RFC3961 §5.1 (INFO / FULL): this is the function DR.
func DeriveRandom(key, usage []byte, e etype.EType) ([]byte, error) {
	n := e.GetCypherBlockBitLength()
	k := e.GetKeySeedBitLength()
	// Ensure the usage constant is at least the size of the cypher block size. Pass it through the nfold algorithm that will "stretch" it if needs be.
	//
	// RFC3961 §5.1 (MUST / PARTIAL): the constant must not be longer than a block, but a longer one is folded rather
	// than refused. All constants of this library are short enough.
	nFoldUsage := Nfold(usage, n)
	// k-truncate implemented by creating a byte array the size of k (k is in bits hence /8).
	out := make([]byte, k/8)
	// Keep feeding the output back into the encryption function until it is no longer short than k.
	_, K, err := e.EncryptData(key, nFoldUsage)
	if err != nil {
		return out, err
	}

	for i := copy(out, K); i < len(out); {
		if _, K, err = e.EncryptData(key, K); err != nil {
			return out, err
		}

		i += copy(out[i:], K)
	}

	return out, nil
}

// DeriveKey derives a key from the protocol key based on the usage and the etype's specific methods.
//
// RFC3961 §5.1 (INFO / FULL): this is the function DK, which makes a key of the output of DR.
func DeriveKey(protocolKey, usage []byte, e etype.EType) ([]byte, error) {
	r, err := e.DeriveRandom(protocolKey, usage)
	if err != nil {
		return nil, err
	}

	return e.RandomToKey(r), nil
}

// RandomToKey returns a key from the bytes provided according to the definition in RFC 3961.
func RandomToKey(b []byte) []byte {
	return b
}

// DES3RandomToKey returns a key from the bytes provided according to the definition in RFC 3961 for DES3 etypes.
//
// RFC3961 §6.3.1 (INFO / FULL): three groups of 56 bits become three keys, each with parity and corrected if it is
// weak.
func DES3RandomToKey(b []byte) []byte {
	r := fixWeakKey(stretch56Bits(b[:7]))
	r2 := fixWeakKey(stretch56Bits(b[7:14]))
	r = append(r, r2...)
	r3 := fixWeakKey(stretch56Bits(b[14:21]))
	r = append(r, r3...)

	return r
}

// DES3StringToKey returns a key derived from the string provided according to the definition in RFC 3961 for DES3 etypes.
//
// RFC 3961 Section 6.3.1 takes the 168-fold of the password concatenated with the salt, and Section 5.1 defines n-fold
// by the least common multiple of n and the input's length, which an empty input does not have. An empty password and
// salt is refused rather than given a key.
//
// ASVS v5.0.0-11.2.4 (L3 / NONE): the n-fold, the parity and the check for weak keys branch on bits of the password and
// key.
// ASVS v5.0.0-11.4.4 (L2 / NONE): RFC 3961 fixes a derivation without iterations.
func DES3StringToKey(secret, salt string, e etype.EType) ([]byte, error) {
	s := secret + salt
	if len(s) == 0 {
		return nil, errors.New("des3 string-to-key is undefined for an empty password and salt")
	}

	// RFC3961 §6.3.1 (INFO / FULL): the 168-fold of the password and the salt makes the intermediate key, and DK with
	// "kerberos" the final one.
	tkey := e.RandomToKey(Nfold([]byte(s), e.GetKeySeedBitLength()))

	return e.DeriveKey(tkey, []byte("kerberos"))
}

// PseudoRandom is the pseudo-random function of the simplified profile, RFC 3961 Section 5.3, which the encryption types
// of RFC 3962 and des3-cbc-hmac-sha1-kd share: https://www.rfc-editor.org/rfc/rfc3961#section-5.3
//
//	tmp1 = H(octet-string)
//	tmp2 = truncate tmp1 to multiple of m
//	PRF = E(DK(protocol-key, prfconstant), tmp2, initial-cipher-state)
//
// The m there is the message block size, which for the ciphers in question is the cipher block size: RFC 3962 Section 6
// gives AES an m of one octet only because of ciphertext stealing, and RFC 6113 Appendix A has the test vectors, which
// take it to be 16.
//
// The encryption types that do not follow the simplified profile define a function of their own: see
// rfc4757.PseudoRandom, rfc6803.DeriveRandom, and rfc8009.DeriveRandom for the PRF of RFC 8009 Section 5.
//
// ASVS v5.0.0-11.4.1 (L1 / NONE): the encryption types this serves have SHA-1, which isn't approved to derive keys. RFC
// 3961 fixes it.
// RFC3961 §5.3 (INFO / FULL): the hash is truncated to a multiple of the cipher block rather than of m, which is one
// octet for AES. That agrees with the test vectors of RFC 6113.
func PseudoRandom(key, b []byte, e etype.EType) ([]byte, error) {
	h := e.GetHashFunc()()
	h.Write(b)
	tmp := h.Sum(nil)
	// RFC6113 §A (INFO / FULL): the hash is truncated to 128 bits for AES and triple DES.
	tmp = tmp[:len(tmp)-len(tmp)%(e.GetCypherBlockBitLength()/8)]

	k, err := e.DeriveKey(key, []byte(prfconstant))
	if err != nil {
		return []byte{}, err
	}

	_, prf, err := e.EncryptData(k, tmp)
	if err != nil {
		return []byte{}, err
	}

	return prf, nil
}

// RFC3961 §6.3.1 (INFO / FULL): the lowest bits of the seven octets are collected in the eighth, in the order given
// there.
func stretch56Bits(b []byte) []byte {
	d := append(make([]byte, 0, len(b)+1), b...)

	var lb byte

	for i, v := range d {
		bv, nb := calcEvenParity(v)

		d[i] = nb
		if bv != 0 {
			lb |= (1 << uint(i+1))
		} else {
			lb &^= (1 << uint(i+1))
		}
	}

	_, lb = calcEvenParity(lb)
	d = append(d, lb)

	return d
}

// RFC3961 §6.3.1 (INFO / FULL): the lowest bit is the parity bit, which makes the number of ones odd.
func calcEvenParity(b byte) (uint8, uint8) {
	lowestbit := b & 0x01
	// c counter of 1s in the first 7 bits of the byte.
	var c int
	// Iterate over the highest 7 bits (hence p starts at 1 not zero) and count the 1s.
	for p := 1; p < 8; p++ {
		v := b & (1 << uint(p))
		if v != 0 {
			c++
		}
	}

	if c%2 == 0 {
		// Even number of 1s so set parity to 1.
		b |= 1
	} else {
		// Odd number of 1s so set parity to 0.
		b &^= 1
	}

	return lowestbit, b
}

// ASVS v5.0.0-11.6.1 (L2 / FULL): a weak or semi-weak DES key is changed to another one.
// RFC3961 §6.2 (MUST / FULL): none of the three keys that a triple DES key is made of is weak or semi-weak. There is no
// single DES.
func fixWeakKey(b []byte) []byte {
	if weak(b) {
		b[7] ^= 0xF0
	}

	return b
}

func weak(b []byte) bool {
	// weak keys from https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-67r1.pdf
	//
	// RFC3961 §6.2 (INFO / FULL): these are the four weak keys and the twelve semi-weak ones.
	weakKeys := [4][]byte{
		{0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01},
		{0xFE, 0xFE, 0xFE, 0xFE, 0xFE, 0xFE, 0xFE, 0xFE},
		{0xE0, 0xE0, 0xE0, 0xE0, 0xF1, 0xF1, 0xF1, 0xF1},
		{0x1F, 0x1F, 0x1F, 0x1F, 0x0E, 0x0E, 0x0E, 0x0E},
	}
	semiWeakKeys := [12][]byte{
		{0x01, 0x1F, 0x01, 0x1F, 0x01, 0x0E, 0x01, 0x0E},
		{0x1F, 0x01, 0x1F, 0x01, 0x0E, 0x01, 0x0E, 0x01},
		{0x01, 0xE0, 0x01, 0xE0, 0x01, 0xF1, 0x01, 0xF1},
		{0xE0, 0x01, 0xE0, 0x01, 0xF1, 0x01, 0xF1, 0x01},
		{0x01, 0xFE, 0x01, 0xFE, 0x01, 0xFE, 0x01, 0xFE},
		{0xFE, 0x01, 0xFE, 0x01, 0xFE, 0x01, 0xFE, 0x01},
		{0x1F, 0xE0, 0x1F, 0xE0, 0x0E, 0xF1, 0x0E, 0xF1},
		{0xE0, 0x1F, 0xE0, 0x1F, 0xF1, 0x0E, 0xF1, 0x0E},
		{0x1F, 0xFE, 0x1F, 0xFE, 0x0E, 0xFE, 0x0E, 0xFE},
		{0xFE, 0x1F, 0xFE, 0x1F, 0xFE, 0x0E, 0xFE, 0x0E},
		{0xE0, 0xFE, 0xE0, 0xFE, 0xF1, 0xFE, 0xF1, 0xFE},
		{0xFE, 0xE0, 0xFE, 0xE0, 0xFE, 0xF1, 0xFE, 0xF1},
	}

	for _, k := range weakKeys {
		if bytes.Equal(b, k) {
			return true
		}
	}

	for _, k := range semiWeakKeys {
		if bytes.Equal(b, k) {
			return true
		}
	}

	return false
}
