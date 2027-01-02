// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package cms

import "errors"

var (
	// ErrUnsigned is returned for content without a signer.
	ErrUnsigned = errors.New("the content is not signed")

	// ErrSHA1 is returned for a signature with SHA-1, unless it is allowed.
	ErrSHA1 = errors.New("the signature is made with SHA-1")

	errMalformed = errors.New("malformed CMS content")
)
