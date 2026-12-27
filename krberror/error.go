// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package krberror provides error type and functions for krb5.
package krberror

import (
	"fmt"
	"strings"
)

// Error type descriptions.
const (
	separator       = " < "
	EncodingError   = "Encoding_Error"
	NetworkingError = "Networking_Error"
	DecryptingError = "Decrypting_Error"
	EncryptingError = "Encrypting_Error"
	ChksumError     = "Checksum_Error"
	KRBMsgError     = "KRBMessage_Handling_Error"
	ConfigError     = "Configuration_Error"
	KDCError        = "KDC_Error"
)

// Krberror is an error type for krb5.
type Krberror struct {
	RootCause string
	EText     []string

	cause error
}

// Error function to implement the error interface.
func (e Krberror) Error() string {
	return fmt.Sprintf("[Root cause: %s] ", e.RootCause) + strings.Join(e.EText, separator)
}

// Unwrap returns the error this one was created from, so that errors.Is and errors.As reach it, for example to read
// the error code of a messages.KRBError returned by the KDC.
//
// ASVS v5.0.0-16.5.3: Callers can tell failures apart by their cause, so that they don't have to guess from the text.
func (e Krberror) Unwrap() error {
	return e.cause
}

// Add another error statement to the error.
func (e *Krberror) Add(et string, s string) {
	e.EText = append([]string{fmt.Sprintf("%s: %s", et, s)}, e.EText...)
}

// New creates a new instance of Krberror.
func New(et, s string) Krberror {
	return Krberror{
		RootCause: et,
		EText:     []string{s},
	}
}

// Errorf appends to or creates a new Krberror.
func Errorf(err error, et, format string, a ...any) Krberror {
	if e, ok := err.(Krberror); ok {
		e.Add(et, fmt.Sprintf(format, a...))
		return e
	}

	e := NewErrorf(et, format+": %s", append(a, err)...)
	e.cause = err

	return e
}

// NewErrorf creates a new Krberror from a formatted string.
func NewErrorf(et, format string, a ...any) Krberror {
	var s string
	if len(a) > 0 {
		s = fmt.Sprintf("%s: %s", et, fmt.Sprintf(format, a...))
	} else {
		s = fmt.Sprintf("%s: %s", et, format)
	}

	return Krberror{
		RootCause: et,
		EText:     []string{s},
	}
}
