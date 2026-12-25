// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package spnego

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/krb5/gssapi"
)

func TestAcceptSecContextVerifiesAHeldMechTokenWithTheAcceptorSettings(t *testing.T) {
	t.Parallel()

	imp, _ := impersonation(t)
	init := SPNEGOClient(kdclessClient(t), impersonationSPN, OnBehalfOf(imp))

	ct, err := init.InitSecContext()
	require.NoError(t, err)

	st := ct.(*SPNEGOToken)
	require.NotNil(t, st.NegTokenInit.mechToken)

	ok, _, status := SPNEGOService(testKeytab(t)).AcceptSecContext(st)
	assert.True(t, ok, status.Message)
	assert.Equal(t, gssapi.StatusComplete, status.Code, status.Message)
}
