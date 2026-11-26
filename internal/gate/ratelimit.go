package gate

import (
	"sync"
	"time"
)

// rateLimiter is a per-key token bucket: n requests per window, refilled
// continuously. Idle buckets are swept so memory stays bounded.
type rateLimiter struct {
	mu      sync.Mutex
	n       float64
	per     time.Duration
	buckets map[string]*bucket
	swept   time.Time
}

type bucket struct {
	tokens float64
	at     time.Time
}

func newRateLimiter(n int, per time.Duration) *rateLimiter {
	return &rateLimiter{n: float64(n), per: per, buckets: map[string]*bucket{}, swept: time.Now()}
}

// allow takes a token for key, or reports how long until one is available.
func (l *rateLimiter) allow(key string) (time.Duration, bool) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.swept) > l.per {
		for k, b := range l.buckets {
			if now.Sub(b.at) > l.per {
				delete(l.buckets, k)
			}
		}
		l.swept = now
	}
	b := l.buckets[key]
	if b == nil {
		b = &bucket{tokens: l.n, at: now}
		l.buckets[key] = b
	}
	rate := l.n / float64(l.per)
	b.tokens = min(l.n, b.tokens+float64(now.Sub(b.at))*rate)
	b.at = now
	if b.tokens < 1 {
		return time.Duration((1 - b.tokens) / rate), false
	}
	b.tokens--
	return 0, true
}
