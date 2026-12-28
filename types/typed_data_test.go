// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package types

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/iana/patype"
	"github.com/go-krb5/krb5/internal/fixture"
)

func TestUnmarshalTypedData(t *testing.T) {
	t.Parallel()

	var a TypedDataSequence

	b, err := hex.DecodeString(fixture.ASN1(t, "typed_data"))
	require.NoError(t, err)

	require.NoError(t, a.Unmarshal(b))

	assert.Equal(t, 2, len(a))

	for _, d := range a {
		assert.Equal(t, patype.PA_SAM_RESPONSE, d.DataType)
		assert.Equal(t, []byte(testPADataValue), d.DataValue)
	}
}
