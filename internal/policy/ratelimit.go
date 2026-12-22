// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package policy

import (
	"math"
	"sync"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// limiter is a set of token buckets keyed by "profile/service". A bucket holds
// at most Rate.N tokens and refills at N per Rate.Per.
type limiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
}

type bucket struct {
	rate   contract.Rate
	tokens float64
	last   time.Time
}

func newLimiter() *limiter { return &limiter{buckets: map[string]*bucket{}} }

// take consumes one token. When none is available it returns the whole
// seconds (>= 1) until one will be.
func (l *limiter) take(key string, r contract.Rate, now time.Time) (ok bool, retryAfter int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.buckets[key]
	if b == nil || b.rate != r {
		b = &bucket{rate: r, tokens: float64(r.N), last: now}
		l.buckets[key] = b
	}
	if el := now.Sub(b.last); el > 0 {
		b.tokens = math.Min(float64(r.N), b.tokens+el.Seconds()*float64(r.N)/r.Per.Seconds())
	}
	b.last = now
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	wait := (1 - b.tokens) * r.Per.Seconds() / float64(r.N)
	return false, max(1, int(math.Ceil(wait)))
}
