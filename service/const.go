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

const defaultJanitorInterval = 5 * time.Minute

var (
	// ASVS v5.0.0-6.8.3 (L2 / PARTIAL): the cache is in the memory of one process, so a replay to another instance, or
	// after a restart, isn't detected within the clock skew.
	// ASVS v5.0.0-15.2.2 (L2 / NONE): the cache has no limit, so a client with a valid ticket can make it grow by
	// authenticating often.
	// RFC4120 §3.2.3 (MUST / NONE): after the record of authenticators is lost, all requests have to be refused until
	// the clock skew has passed. A service that is restarted accepts them at once.
	// RFC4120 §3.2.3 (MUST / NONE): servers with the same principal have to share the cache. It is only shared within
	// one process.
	replayCache     Cache
	once            sync.Once
	janitorInterval atomic.Int64
)
