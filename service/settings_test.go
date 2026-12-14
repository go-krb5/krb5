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

func TestSettingsUnauthorizedHandlerShouldDefaultToNil(t *testing.T) {
	t.Parallel()

	assert.Nil(t, NewSettings(nil).UnauthorizedHandler())
}

func TestSettingsUnauthorizedHandlerShouldRoundTrip(t *testing.T) {
	t.Parallel()

	h := http.NotFoundHandler()

	assert.NotNil(t, NewSettings(nil, UnauthorizedHandler(h)).UnauthorizedHandler())
}
