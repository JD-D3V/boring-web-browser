package server

import (
	"container/list"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

type rateBucket struct {
	key        string
	tokens     float64
	lastRefill time.Time
	lastSeen   time.Time
}

// ipRateLimiter is a bounded per-IP token-bucket rate limiter.
//
// Active buckets are tracked in an LRU list alongside a map so idle entries
// expire from the tail in amortized O(1) time and the map can never grow
// beyond maxEntries under a spoofed-IP flood.
type ipRateLimiter struct {
	mu         sync.Mutex
	rate       float64
	burst      int
	maxEntries int
	idleTTL    time.Duration
	now        func() time.Time
	entries    map[string]*list.Element
	lru        *list.List
}

func newIPRateLimiter(rate float64, burst, maxEntries int, idleTTL time.Duration, now func() time.Time) *ipRateLimiter {
	if math.IsNaN(rate) || math.IsInf(rate, 0) || rate < 0 {
		rate = 0
	}
	if maxEntries <= 0 {
		maxEntries = DefaultRateLimitMaxEntries
	}
	if idleTTL <= 0 {
		idleTTL = DefaultRateLimitIdleTTL
	}
	if now == nil {
		now = time.Now
	}
	return &ipRateLimiter{
		rate:       rate,
		burst:      burst,
		maxEntries: maxEntries,
		idleTTL:    idleTTL,
		now:        now,
		entries:    make(map[string]*list.Element),
		lru:        list.New(),
	}
}

// Allow consumes one token for key if available. When denied, retryAfter gives
// the minimum wait before one token will be available.
func (l *ipRateLimiter) Allow(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	l.evictIdleLocked(now)

	if l.burst <= 0 {
		return false, time.Second
	}

	if elem, ok := l.entries[key]; ok {
		b := elem.Value.(*rateBucket)
		l.lru.MoveToFront(elem)
		elapsed := now.Sub(b.lastRefill).Seconds()
		if elapsed > 0 && l.rate > 0 {
			b.tokens = math.Min(float64(l.burst), b.tokens+elapsed*l.rate)
			b.lastRefill = now
		} else if elapsed < 0 {
			// Guard against wall-clock steps backwards.
			b.lastRefill = now
		}
		b.lastSeen = now
		if b.tokens >= 1.0 {
			b.tokens -= 1.0
			return true, 0
		}
		return false, l.retryAfterLocked(b.tokens)
	}

	for len(l.entries) >= l.maxEntries {
		tail := l.lru.Back()
		if tail == nil {
			break
		}
		b := tail.Value.(*rateBucket)
		delete(l.entries, b.key)
		l.lru.Remove(tail)
	}

	b := &rateBucket{
		key:        key,
		tokens:     float64(l.burst) - 1.0,
		lastRefill: now,
		lastSeen:   now,
	}
	elem := l.lru.PushFront(b)
	l.entries[key] = elem
	return true, 0
}

func (l *ipRateLimiter) retryAfterLocked(tokens float64) time.Duration {
	if l.rate <= 0 {
		return time.Second
	}
	need := 1.0 - tokens
	if need <= 0 {
		return 0
	}
	wait := time.Duration(math.Ceil((need / l.rate) * float64(time.Second)))
	if wait <= 0 {
		return time.Millisecond
	}
	return wait
}

func (l *ipRateLimiter) evictIdleLocked(now time.Time) int {
	evicted := 0
	for {
		tail := l.lru.Back()
		if tail == nil {
			break
		}
		b := tail.Value.(*rateBucket)
		if now.Sub(b.lastSeen) < l.idleTTL {
			break
		}
		delete(l.entries, b.key)
		l.lru.Remove(tail)
		evicted++
	}
	return evicted
}

// Sweep removes all entries idle for at least idleTTL and returns the count
// evicted.
func (l *ipRateLimiter) Sweep() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.evictIdleLocked(l.now())
}

// Len returns the number of client buckets currently held in memory.
func (l *ipRateLimiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.entries)
}

// ParseTrustedProxies parses a comma-separated list of IP addresses or CIDR
// prefixes (for example "127.0.0.1,10.0.0.0/8,::1/128").
func ParseTrustedProxies(raw string) ([]netip.Prefix, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	out := make([]netip.Prefix, 0, len(parts))
	for _, part := range parts {
		token := strings.TrimSpace(part)
		if token == "" {
			continue
		}
		if strings.Contains(token, "/") {
			pfx, err := netip.ParsePrefix(token)
			if err != nil {
				return nil, fmt.Errorf("invalid trusted proxy CIDR %q: %w", token, err)
			}
			out = append(out, pfx.Masked())
			continue
		}
		addr, err := netip.ParseAddr(token)
		if err != nil {
			return nil, fmt.Errorf("invalid trusted proxy IP %q: %w", token, err)
		}
		addr = addr.Unmap()
		out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return out, nil
}

func parseCanonicalAddr(raw string) (netip.Addr, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return netip.Addr{}, false
	}
	if host, _, err := net.SplitHostPort(trimmed); err == nil {
		trimmed = host
	}
	trimmed = strings.TrimPrefix(strings.TrimSuffix(trimmed, "]"), "[")
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func addrInPrefixes(addr netip.Addr, prefixes []netip.Prefix) bool {
	for _, pfx := range prefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// clientIP determines the client IP key for rate limiting. Forwarded headers
// are ignored unless trustProxy is enabled and the immediate peer is allowed.
// When X-Forwarded-For contains multiple addresses, the rightmost untrusted
// valid address is selected so clients cannot spoof earlier hops.
func clientIP(r *http.Request, trustProxy bool, trustedProxies []netip.Prefix) string {
	peerAddr, hasPeer := parseCanonicalAddr(r.RemoteAddr)
	fallback := r.RemoteAddr
	if hasPeer {
		fallback = peerAddr.String()
	}

	if !trustProxy {
		return fallback
	}
	if len(trustedProxies) > 0 && (!hasPeer || !addrInPrefixes(peerAddr, trustedProxies)) {
		return fallback
	}

	if xffHeaders := r.Header.Values("X-Forwarded-For"); len(xffHeaders) > 0 {
		for h := len(xffHeaders) - 1; h >= 0; h-- {
			parts := strings.Split(xffHeaders[h], ",")
			for i := len(parts) - 1; i >= 0; i-- {
				addr, ok := parseCanonicalAddr(parts[i])
				if !ok {
					continue
				}
				if len(trustedProxies) > 0 && addrInPrefixes(addr, trustedProxies) {
					continue
				}
				return addr.String()
			}
		}
	}

	if xriHeaders := r.Header.Values("X-Real-IP"); len(xriHeaders) > 0 {
		for i := len(xriHeaders) - 1; i >= 0; i-- {
			if addr, ok := parseCanonicalAddr(xriHeaders[i]); ok {
				return addr.String()
			}
		}
	}

	return fallback
}
