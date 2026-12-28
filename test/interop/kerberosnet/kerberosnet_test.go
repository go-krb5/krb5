// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package kerberosnet

import (
	"testing"

	"github.com/go-krb5/krb5/spnego"

	"github.com/go-krb5/krb5/test/interop/internal/suite"
)

func TestInterop(t *testing.T) {
	suite.Run(t, suite.Implementation{
		Name:                  "kerberosnet",
		ETypes:                []string{suite.AES256, suite.AES128, suite.AES256SHA2, suite.AES128SHA2},
		KDC:                   true,
		CCache:                true,
		PAC:                   true,
		WithoutDelegation:     true,
		WithoutMessages:       true,
		WithoutChannelBinding: true,
		WithoutUserToUser:     true,
		WithoutForwarded:      true,
		Refusal:               "KRB_ERR_GENERIC",
		ChangesRenewal:        true,
		WebClient:             true,
		WebServer:             true,
		Initiator:             []spnego.KRB5TokenOption{spnego.AcceptUnframedAPRep()},
		Subkey:                []spnego.KRB5TokenOption{spnego.AcceptAPRepUnderSubkey()},
	})
}
