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

			actual, err := parseDuration(d.In)

			if reason, ok := mitDurationDivergences[d.In]; ok {
				assert.Error(t, err, "input %q is rejected where MIT accepts it, because %s; parseDuration: %s", d.In, reason, actual)

				return
			}

			if !d.OK {
				assert.Error(t, err, "input %q: MIT rejects it; parseDuration: %s", d.In, actual)

				return
			}

			require.NoError(t, err, "input %q", d.In)
			assert.Equal(t, time.Duration(d.Seconds)*time.Second, actual, "input %q", d.In)
		})
	}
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
