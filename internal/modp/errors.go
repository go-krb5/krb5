// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package modp

import "errors"

// ErrInvalidPublicKey is returned for a public key that isn't between 2 and p-2, so that the shared secret would be one
// that anyone can guess.
var ErrInvalidPublicKey = errors.New("the Diffie-Hellman public key is out of range")
