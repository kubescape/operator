package gatewayca

import (
	"net"
	"sync"

	"github.com/hashicorp/golang-lru/v2/simplelru"
	"golang.org/x/time/rate"
)

// SourceLimit is the per-source-address token bucket checked before the global limit; zero values take the defaults.
type SourceLimit struct {
	PerSecond float64
	Burst     int
	// MaxSources caps the buckets kept; the least recently seen source is forgotten first.
	MaxSources int
}

// DefaultSourceLimit lets a source make one request a second, five at once, and keeps 4096 sources.
var DefaultSourceLimit = SourceLimit{PerSecond: 1, Burst: 5, MaxSources: 4096}

type sourceLimiter struct {
	limit rate.Limit
	burst int

	mu      sync.Mutex
	buckets *simplelru.LRU[string, *rate.Limiter]
}

func newSourceLimiter(l SourceLimit) *sourceLimiter {
	if l.PerSecond <= 0 {
		l.PerSecond = DefaultSourceLimit.PerSecond
	}
	if l.Burst <= 0 {
		l.Burst = DefaultSourceLimit.Burst
	}
	if l.MaxSources <= 0 {
		l.MaxSources = DefaultSourceLimit.MaxSources
	}
	buckets, _ := simplelru.NewLRU[string, *rate.Limiter](l.MaxSources, nil) // errors only on a size below 1
	return &sourceLimiter{limit: rate.Limit(l.PerSecond), burst: l.Burst, buckets: buckets}
}

// allow takes a token from the bucket of the request's source address (the peer, never a forwarded header).
func (s *sourceLimiter) allow(remoteAddr string) bool {
	source := remoteAddr
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		source = host
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.buckets.Get(source)
	if !ok {
		b = rate.NewLimiter(s.limit, s.burst)
		s.buckets.Add(source, b)
	}
	return b.Allow()
}
