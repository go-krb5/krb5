// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMITParseDuration(t *testing.T) {
	t.Parallel()

	for i, d := range loadMITConfig(t).Durations {
		t.Run(fmt.Sprintf("%03d", i), func(t *testing.T) {
			t.Parallel()

			got, err := parseDuration(d.In)

			if reason, ok := mitDurationDivergences[d.In]; ok {
				assert.Error(t, err, "input %q is rejected where MIT accepts it, because %s; parseDuration: %s", d.In, reason, got)

				return
			}

			if !d.OK {
				assert.Error(t, err, "input %q: MIT rejects it; parseDuration: %s", d.In, got)

				return
			}

			require.NoError(t, err, "input %q", d.In)
			assert.Equal(t, time.Duration(d.Seconds)*time.Second, got, "input %q", d.In)
		})
	}
}

// mitDurationDivergences are the durations MIT krb5 accepts and this library deliberately rejects, with the reason.
var mitDurationDivergences = map[string]string{
	// MIT returns one second for this, reading the leading digits and discarding the fraction and unit that follow
	// rather than rejecting the input; a fraction has no meaning in its grammar, and the time it yields is not the
	// one written.
	"1.5h": "MIT reads only the leading digits and discards the rest",
}

type mitConfig struct {
	Durations []mitDuration `json:"durations"`
}

type mitDuration struct {
	In      string `json:"in"`
	OK      bool   `json:"ok"`
	Seconds int64  `json:"seconds"`
}

func loadMITConfig(t *testing.T) mitConfig {
	t.Helper()

	data, err := os.ReadFile("../test/testdata/mit/config.json")
	require.NoError(t, err)

	var fixture mitConfig

	require.NoError(t, json.Unmarshal(data, &fixture))
	require.NotEmpty(t, fixture.Durations)

	return fixture
}
