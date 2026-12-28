// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"sync"
	"sync/atomic"
	"time"
)

// defaultJanitorInterval is the interval used when a caller asks for a non-positive one. It matches the floor
// Settings.MaxClockSkew applies, because an entry has to outlive the skew it is protecting against.
const defaultJanitorInterval = 5 * time.Minute

var (
	// MISS ASVS v5.0.0-6.8.3: An assertion should only be used once. The cache is in the memory of one process, so a
	// replay to another instance, or after a restart, isn't detected within the clock skew.
	//
	// MISS ASVS v5.0.0-15.2.2: The cache has no limit. A client with a valid ticket can make it grow by authenticating
	// often, until entries expire.
	replayCache     Cache
	once            sync.Once
	janitorInterval atomic.Int64
)
