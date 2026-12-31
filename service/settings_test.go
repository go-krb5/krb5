// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAssertAcceptorSubkeyShouldBeOffUnlessSet(t *testing.T) {
	t.Parallel()

	assert.False(t, NewSettings(nil).AssertAcceptorSubkey())
	assert.True(t, NewSettings(nil, AssertAcceptorSubkey(true)).AssertAcceptorSubkey())
	assert.False(t, NewSettings(nil, AssertAcceptorSubkey(false)).AssertAcceptorSubkey())
}

// RFC 4121 Section 4.1.1.
func TestAcceptMissingGSSAPIChecksumShouldBeOffUnlessSet(t *testing.T) {
	t.Parallel()

	assert.False(t, NewSettings(nil).AcceptMissingGSSAPIChecksum())
	assert.True(t, NewSettings(nil, AcceptMissingGSSAPIChecksum(true)).AcceptMissingGSSAPIChecksum())
	assert.False(t, NewSettings(nil, AcceptMissingGSSAPIChecksum(false)).AcceptMissingGSSAPIChecksum())
}

// RFC 4121 Section 4.1.
func TestAcceptUnframedAPReqShouldBeOffUnlessSet(t *testing.T) {
	t.Parallel()

	assert.False(t, NewSettings(nil).AcceptUnframedAPReq())
	assert.True(t, NewSettings(nil, AcceptUnframedAPReq(true)).AcceptUnframedAPReq())
	assert.False(t, NewSettings(nil, AcceptUnframedAPReq(false)).AcceptUnframedAPReq())
}

// RFC 4120 Section 5.2.6.
func TestAcceptUnknownAuthorizationDataShouldBeOffUnlessSet(t *testing.T) {
	t.Parallel()

	assert.False(t, NewSettings(nil).AcceptUnknownAuthorizationData())
	assert.True(t, NewSettings(nil, AcceptUnknownAuthorizationData(true)).AcceptUnknownAuthorizationData())
	assert.False(t, NewSettings(nil, AcceptUnknownAuthorizationData(false)).AcceptUnknownAuthorizationData())
}

// RFC 4120 Section 3.2.4.
func TestAnswerWithoutMutualRequestShouldBeOffUnlessSet(t *testing.T) {
	t.Parallel()

	assert.False(t, NewSettings(nil).AnswerWithoutMutualRequest())
	assert.True(t, NewSettings(nil, AnswerWithoutMutualRequest(true)).AnswerWithoutMutualRequest())
	assert.False(t, NewSettings(nil, AnswerWithoutMutualRequest(false)).AnswerWithoutMutualRequest())
}

func TestSettingsUnauthorizedHandlerShouldDefaultToNil(t *testing.T) {
	t.Parallel()

	assert.Nil(t, NewSettings(nil).UnauthorizedHandler())
}

func TestSettingsUnauthorizedHandlerShouldRoundTrip(t *testing.T) {
	t.Parallel()

	h := http.NotFoundHandler()

	assert.NotNil(t, NewSettings(nil, UnauthorizedHandler(h)).UnauthorizedHandler())
}
