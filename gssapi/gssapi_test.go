// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package gssapi

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/go-krb5/x/encoding/asn1"
)

func TestOID(t *testing.T) {
	var tests = []struct {
		name OIDName
		oid  []int
	}{
		{OIDMSLegacyKRB5, []int{1, 2, 840, 48018, 1, 2, 2}},
		{OIDKRB5, []int{1, 2, 840, 113554, 1, 2, 2}},
		{OIDSPNEGO, []int{1, 3, 6, 1, 5, 5, 2}},
		{OIDGSSIAKerb, []int{1, 3, 6, 1, 5, 2, 5}},
	}

	for _, tst := range tests {
		oid := asn1.ObjectIdentifier(tst.oid)
		assert.True(t, oid.Equal(tst.name.OID()), "OID value not as expected for %s", tst.name)
	}
}

func TestStatusErrorDescribesTheCode(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		have     Status
		expected string
	}{
		{name: "Code", have: Status{Code: StatusBadBindings}, expected: "channel binding mismatch"},
		{name: "CodeAndMessage", have: Status{Code: StatusDefectiveToken, Message: "too short"}, expected: "defective token detected: too short"},
		{name: "UnknownCode", have: Status{Code: -1}, expected: "unknown GSS-API error status"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assert.EqualError(t, tc.have, tc.expected)
		})
	}
}
