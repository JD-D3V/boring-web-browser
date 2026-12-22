package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestRateLimiterBurstAndRefill(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	rl := newIPRateLimiter(2.0, 3, 100, 10*time.Minute, func() time.Time { return now })

	// Initial burst of 3 requests succeeds immediately.
	for i := range 3 {
		ok, retry := rl.Allow("198.51.100.1")
		if !ok || retry != 0 {
			t.Fatalf("burst request %d: want allowed, got ok=%v retry=%v", i, ok, retry)
		}
	}

	// 4th request at the same instant is rejected with ~500ms retry-after.
	ok, retry := rl.Allow("198.51.100.1")
	if ok {
		t.Fatal("4th request should be denied after exhausting burst")
	}
	if retry < 450*time.Millisecond || retry > 550*time.Millisecond {
		t.Fatalf("want retry around 500ms, got %v", retry)
	}

	// After 250ms only 0.5 tokens refilled: still denied.
	now = now.Add(250 * time.Millisecond)
	ok, retry = rl.Allow("198.51.100.1")
	if ok {
		t.Fatal("request with 0.5 tokens should still be denied")
	}
	if retry < 200*time.Millisecond || retry > 300*time.Millisecond {
		t.Fatalf("want retry around 250ms, got %v", retry)
	}

	// After another 250ms (total 500ms), 1 token is available.
	now = now.Add(250 * time.Millisecond)
	ok, _ = rl.Allow("198.51.100.1")
	if !ok {
		t.Fatal("request should succeed after 1 token refilled")
	}
	ok, _ = rl.Allow("198.51.100.1")
	if ok {
		t.Fatal("immediate follow-up should be denied")
	}

	// Long idle wait refills tokens up to burst cap (3), never beyond.
	now = now.Add(30 * time.Second)
	for i := range 3 {
		ok, _ = rl.Allow("198.51.100.1")
		if !ok {
			t.Fatalf("refilled burst request %d should succeed", i)
		}
	}
	if ok, _ = rl.Allow("198.51.100.1"); ok {
		t.Fatal("tokens exceeded burst cap after long idle period")
	}
}

func TestRateLimiterBackwardClock(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	rl := newIPRateLimiter(1.0, 1, 10, time.Minute, func() time.Time { return now })

	if ok, _ := rl.Allow("198.51.100.2"); !ok {
		t.Fatal("first request should succeed")
	}
	// Step wall clock backwards by 5 minutes.
	now = now.Add(-5 * time.Minute)
	if ok, _ := rl.Allow("198.51.100.2"); ok {
		t.Fatal("backward clock step must not grant extra tokens")
	}
	// Advancing 1 second from the stepped clock refills normally.
	now = now.Add(time.Second)
	if ok, _ := rl.Allow("198.51.100.2"); !ok {
		t.Fatal("refill should recover cleanly after backward clock step")
	}
}

func TestRateLimiterEvictionCapAndLRU(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	const maxEntries = 10
	rl := newIPRateLimiter(1.0, 1, maxEntries, 10*time.Minute, func() time.Time { return now })

	// Exhaust hot IP's single token.
	hotIP := "198.51.100.1"
	if ok, _ := rl.Allow(hotIP); !ok {
		t.Fatal("hot IP first request should succeed")
	}

	// Flood 500 distinct IPs while keeping hotIP touched periodically.
	for i := range 500 {
		ip := fmt.Sprintf("203.0.%d.%d", i/250, i%250)
		rl.Allow(ip)
		if got := rl.Len(); got > maxEntries {
			t.Fatalf("map grew past maxEntries=%d: got %d", maxEntries, got)
		}
		if i%5 == 0 {
			// Touching hotIP keeps it near the front of the LRU, so it must
			// stay tracked (and still denied at t=0) instead of being reset.
			if ok, _ := rl.Allow(hotIP); ok {
				t.Fatalf("hot IP was prematurely evicted and reset at iteration %d", i)
			}
		}
	}
	if got := rl.Len(); got != maxEntries {
		t.Fatalf("want exact cap %d after flood, got %d", maxEntries, got)
	}
}

func TestRateLimiterIdleEviction(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	rl := newIPRateLimiter(10.0, 10, 100, 5*time.Minute, func() time.Time { return now })

	for i := range 25 {
		rl.Allow(fmt.Sprintf("198.51.100.%d", i+1))
	}
	if got := rl.Len(); got != 25 {
		t.Fatalf("want 25 entries, got %d", got)
	}

	// Just before idleTTL expires, nothing is evicted.
	now = now.Add(4*time.Minute + 59*time.Second)
	if evicted := rl.Sweep(); evicted != 0 {
		t.Fatalf("want 0 evicted before TTL, got %d", evicted)
	}
	if got := rl.Len(); got != 25 {
		t.Fatalf("want 25 entries before TTL, got %d", got)
	}

	// Once idleTTL elapses, the next Allow lazily evicts all expired entries.
	now = now.Add(2 * time.Second)
	rl.Allow("203.0.113.1")
	if got := rl.Len(); got != 1 {
		t.Fatalf("want 1 entry after idle eviction on Allow, got %d", got)
	}

	// Sweep clears the remaining entry once it also goes idle.
	now = now.Add(5 * time.Minute)
	if evicted := rl.Sweep(); evicted != 1 {
		t.Fatalf("want 1 evicted by Sweep, got %d", evicted)
	}
	if got := rl.Len(); got != 0 {
		t.Fatalf("want 0 entries after Sweep, got %d", got)
	}
}

func TestRateLimiterConcurrent(t *testing.T) {
	rl := newIPRateLimiter(50.0, 5, 32, 50*time.Millisecond, nil)
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 100 {
				ip := fmt.Sprintf("198.51.%d.%d", id, i%20)
				rl.Allow(ip)
				if i%10 == 0 {
					rl.Sweep()
					if rl.Len() > 32 {
						t.Errorf("bounded map exceeded cap 32: %d", rl.Len())
					}
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestClientIPExtraction(t *testing.T) {
	trusted, err := ParseTrustedProxies("127.0.0.1, 10.0.0.0/8, ::1")
	if err != nil {
		t.Fatalf("parse trusted proxies: %v", err)
	}

	t.Run("untrusted mode ignores forwarded headers", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/command/", nil)
		req.RemoteAddr = "[::ffff:203.0.113.5]:44321"
		req.Header.Set("X-Forwarded-For", "198.51.100.99")
		req.Header.Set("X-Real-IP", "198.51.100.88")
		if got := clientIP(req, false, trusted); got != "203.0.113.5" {
			t.Fatalf("want 203.0.113.5, got %q", got)
		}
	})

	t.Run("trusted mode rejects headers from untrusted peer", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/command/", nil)
		req.RemoteAddr = "198.51.100.9:51234"
		req.Header.Set("X-Forwarded-For", "203.0.113.77")
		if got := clientIP(req, true, trusted); got != "198.51.100.9" {
			t.Fatalf("want 198.51.100.9, got %q", got)
		}
	})

	t.Run("trusted peer picks rightmost untrusted XFF hop", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/command/", nil)
		req.RemoteAddr = "10.0.0.2:443"
		req.Header.Set("X-Forwarded-For", "1.2.3.4, 203.0.113.7, 10.0.0.3")
		if got := clientIP(req, true, trusted); got != "203.0.113.7" {
			t.Fatalf("want 203.0.113.7, got %q", got)
		}
	})

	t.Run("trusted peer picks rightmost untrusted XFF hop across multiple header lines", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/command/", nil)
		req.RemoteAddr = "10.0.0.2:443"
		// Client forged the first header line; proxy appended a second line.
		req.Header.Add("X-Forwarded-For", "1.2.3.4")
		req.Header.Add("X-Forwarded-For", "203.0.113.19, 10.0.0.3")
		if got := clientIP(req, true, trusted); got != "203.0.113.19" {
			t.Fatalf("want 203.0.113.19, got %q", got)
		}
	})

	t.Run("trusted peer falls back to rightmost X-Real-IP header", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/command/", nil)
		req.RemoteAddr = "[::1]:54321"
		req.Header.Add("X-Real-IP", "1.2.3.4")
		req.Header.Add("X-Real-IP", "203.0.113.8")
		if got := clientIP(req, true, trusted); got != "203.0.113.8" {
			t.Fatalf("want 203.0.113.8, got %q", got)
		}
	})
}

func TestParseTrustedProxiesValidation(t *testing.T) {
	if pfx, err := ParseTrustedProxies(""); err != nil || len(pfx) != 0 {
		t.Fatalf("empty input: pfx=%v err=%v", pfx, err)
	}
	if _, err := ParseTrustedProxies("not-an-ip"); err == nil {
		t.Fatal("expected error for invalid IP")
	}
	if _, err := ParseTrustedProxies("10.0.0.0/99"); err == nil {
		t.Fatal("expected error for invalid CIDR")
	}
}
