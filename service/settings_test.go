package service

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAssertAcceptorSubkeyShouldBeOffUnlessSet(t *testing.T) {
	t.Parallel()

	assert.False(t, NewSettings(nil).AssertAcceptorSubkey())
	assert.True(t, NewSettings(nil, AssertAcceptorSubkey(true)).AssertAcceptorSubkey())
	assert.False(t, NewSettings(nil, AssertAcceptorSubkey(false)).AssertAcceptorSubkey())
}
