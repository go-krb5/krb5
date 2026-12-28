// SPDX-FileCopyrightText: 2018 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package krberror

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestErrorf(t *testing.T) {
	err, krberr := errors.New("an error"), NewErrorf("another error", "some text")

	testCases := []struct {
		name     string
		have     error
		format   string
		args     []any
		expected string
	}{
		{name: "Error", have: err, format: "some text", expected: "[Root cause: cause] cause: some text: an error"},
		{name: "ErrorWithArguments", have: err, format: "arg1=%d arg2=%s", args: []any{123, "arg"}, expected: "[Root cause: cause] cause: arg1=123 arg2=arg: an error"},
		{name: "Krberror", have: krberr, format: "some text", expected: "[Root cause: another error] cause: some text < another error: some text"},
		{name: "KrberrorWithArguments", have: krberr, format: "arg1=%d arg2=%s", args: []any{123, "arg"}, expected: "[Root cause: another error] cause: arg1=123 arg2=arg < another error: some text"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, Errorf(tc.have, "cause", tc.format, tc.args...).Error())
		})
	}
}

func TestErrorfKeepsTheCause(t *testing.T) {
	t.Parallel()

	cause := errors.New("cause")

	err := Errorf(Errorf(cause, KDCError, "inner %d", 1), NetworkingError, "outer")

	assert.ErrorIs(t, err, cause)
	assert.Equal(t, "[Root cause: KDC_Error] Networking_Error: outer < KDC_Error: inner 1: cause", err.Error())
	assert.NoError(t, errors.Unwrap(NewErrorf(KDCError, "no cause")))
}
