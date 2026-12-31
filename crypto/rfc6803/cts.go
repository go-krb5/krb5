// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package rfc6803

import (
	"crypto/cipher"
	"fmt"
	"slices"
)

// encryptCTS encrypts with CBC and ciphertext stealing, from an initial vector of zeros. It returns the initial vector
// for the next encryption too, which is the encrypted last block of the plaintext.
//
// This is what RFC 3962 Section 5 describes. The last two blocks are always exchanged, also if the last one is complete,
// and a single block is encrypted with CBC alone.
//
// RFC6803 §6 (INFO / FULL): this is CBC with ciphertext stealing as for AES, and the encrypted last block of the
// plaintext is the new cipher state.
func encryptCTS(b cipher.Block, plaintext []byte) (iv, ciphertext []byte, err error) {
	size, n := b.BlockSize(), len(plaintext)

	if n < size {
		return nil, nil, fmt.Errorf("plaintext is too short: %d bytes, need at least %d", n, size)
	}

	c := make([]byte, blocks(n, size)*size)
	copy(c, plaintext)

	cipher.NewCBCEncrypter(b, make([]byte, size)).CryptBlocks(c, c) //nolint:gosec // G407: the confounder takes its place.

	iv = slices.Clone(c[len(c)-size:])

	if len(c) > size {
		copy(c[len(c)-size:], c[len(c)-2*size:])
		copy(c[len(c)-2*size:], iv)
	}

	return iv, c[:n], nil
}

// RFC6803 §6 (INFO / PARTIAL): the ciphertext stealing is undone, but the new cipher state is not returned.
func decryptCTS(b cipher.Block, ciphertext []byte) ([]byte, error) {
	size, n := b.BlockSize(), len(ciphertext)

	// ASVS v5.0.0-1.4.1 (L2 / FULL): the length of the ciphertext is checked before it is sliced.
	if n < size {
		return nil, fmt.Errorf("ciphertext is too short: %d bytes, need at least %d", n, size)
	}

	c := make([]byte, blocks(n, size)*size)
	copy(c, ciphertext)

	if len(c) > size {
		// The plaintext of the last block was padded with zeros, so what its decryption has there is the part of the
		// block before that was left out.
		last := slices.Clone(c[len(c)-2*size : len(c)-size])
		stolen := make([]byte, size)
		b.Decrypt(stolen, last)

		copy(stolen, ciphertext[len(c)-size:])
		copy(c[len(c)-2*size:], stolen)
		copy(c[len(c)-size:], last)
	}

	cipher.NewCBCDecrypter(b, make([]byte, size)).CryptBlocks(c, c)

	return c[:n], nil
}

func blocks(n, size int) int {
	return (n + size - 1) / size
}
