// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package krberror

import (
	"fmt"
	"strings"
)

// Krberror is an error type for krb5.
type Krberror struct {
	RootCause string
	EText     []string

	cause error
}

// Error function to implement the error interface.
//
// ASVS v5.0.0-16.5.1 (L2 / SCOPE): the text has the details of every cause, such as names and the errors of the KDC.
// Log it, and send a generic message to a client.
func (e Krberror) Error() string {
	return fmt.Sprintf("[Root cause: %s] ", e.RootCause) + strings.Join(e.EText, separator)
}

// Unwrap returns the error this one was created from, so that [errors.Is] and [errors.As] reach it, for example to read
// the error code of a messages.KRBError returned by the KDC.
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
