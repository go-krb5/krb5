// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package kerby

import (
	"math"
	"testing"

	"github.com/go-krb5/krb5/gssapi"
	"github.com/go-krb5/krb5/service"
	"github.com/go-krb5/krb5/spnego"

	"github.com/go-krb5/krb5/test/interop/internal/suite"
)

func TestInterop(t *testing.T) {
	suite.Run(t, suite.Implementation{
		Name:                  "kerby",
		ETypes:                []string{suite.AES256, suite.AES128, suite.DES3, suite.RC4},
		KDC:                   true,
		CCache:                true,
		WithoutDelegation:     true,
		WithoutLegacyMessages: true,
		WithoutChannelBinding: true,
		WithoutCache:          true,
		WithoutUserToUser:     true,
		WithoutForwarded:      true,
		IgnoresReplays:        true,
		Reports:               suite.ServicePrincipal + "@" + suite.Realm + "||hello",
		Refusal:               "KRB_AP_ERR_BAD_INTEGRITY",
		ChangesRenewal:        true,
		Initiator:             []spnego.KRB5TokenOption{spnego.AcceptAPRepUnderSubkey(), spnego.AcceptorSequenceFromInitiator()},
		Acceptor:              []func(*service.Settings){service.AcceptMissingGSSAPIChecksum(true), service.AnswerWithoutMutualRequest(true)},
		AcceptorLayer:         []gssapi.SecurityLayerOption{gssapi.InitialReceiveSequenceNumber(math.MaxUint32), gssapi.SequenceNumbersOf32Bits()},
	})
}
