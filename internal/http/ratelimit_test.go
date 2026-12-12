package bridgehttp

import (
	"net/http/httptest"
	"testing"
	"time"
)

func TestRateLimiter(t *testing.T) {
	limiter := newRateLimiter(60, 2, nil)
	now := time.Now()
	if !limiter.allow("client", now) {
		t.Fatal("first request should be allowed")
	}
	if !limiter.allow("client", now) {
		t.Fatal("second request should be allowed")
	}
	if limiter.allow("client", now) {
		t.Fatal("third request should be limited")
	}
	if !limiter.allow("client", now.Add(time.Second)) {
		t.Fatal("request should be allowed after token refill")
	}
}

func TestRateLimiterTrustedProxy(t *testing.T) {
	limiter := newRateLimiter(60, 2, []string{"192.0.2.10"})
	req := httptest.NewRequest("GET", "/authorize", nil)
	req.RemoteAddr = "192.0.2.10:1234"
	req.Header.Set("X-Forwarded-For", "198.51.100.1, 192.0.2.10")
	if got := limiter.clientKey(req); got != "198.51.100.1" {
		t.Fatalf("client key = %q", got)
	}
}

func TestRateLimiterIgnoresForgedForwardedEntries(t *testing.T) {
	limiter := newRateLimiter(60, 2, []string{"192.0.2.0/24"})
	for _, tc := range []struct {
		name    string
		headers []string
		want    string
	}{
		{name: "client prepends a forged address", headers: []string{"203.0.113.66, 198.51.100.1"}, want: "198.51.100.1"},
		{name: "chain of trusted proxies", headers: []string{"203.0.113.66, 198.51.100.1, 192.0.2.20"}, want: "198.51.100.1"},
		{name: "repeated headers", headers: []string{"203.0.113.66", "198.51.100.1"}, want: "198.51.100.1"},
		{name: "unparsable hop stops the walk", headers: []string{"198.51.100.1, garbage"}, want: "192.0.2.10"},
		{name: "no header", want: "192.0.2.10"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/authorize", nil)
			req.RemoteAddr = "192.0.2.10:1234"
			for _, h := range tc.headers {
				req.Header.Add("X-Forwarded-For", h)
			}
			if got := limiter.clientKey(req); got != tc.want {
				t.Fatalf("client key = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestRateLimiterIgnoresForwardedFromUntrustedPeer(t *testing.T) {
	limiter := newRateLimiter(60, 2, []string{"192.0.2.10"})
	req := httptest.NewRequest("GET", "/authorize", nil)
	req.RemoteAddr = "198.51.100.7:1234"
	req.Header.Set("X-Forwarded-For", "203.0.113.66")
	if got := limiter.clientKey(req); got != "198.51.100.7" {
		t.Fatalf("client key = %q", got)
	}
	if !limiter.untrustedForwarding(req) {
		t.Fatal("forwarding from an untrusted peer should be reported")
	}
}

func TestRateLimiterGroupsIPv6By64(t *testing.T) {
	limiter := newRateLimiter(60, 2, nil)
	key := func(addr string) string {
		req := httptest.NewRequest("GET", "/authorize", nil)
		req.RemoteAddr = addr
		return limiter.clientKey(req)
	}
	a, b := key("[2001:db8:1:2::1]:1234"), key("[2001:db8:1:2:ffff::9]:1234")
	if a != b || a != "2001:db8:1:2::/64" {
		t.Fatalf("addresses in one /64 got keys %q and %q", a, b)
	}
	if c := key("[2001:db8:1:3::1]:1234"); c == a {
		t.Fatalf("different /64 shares key %q", c)
	}
	if v4 := key("[::ffff:198.51.100.1]:1234"); v4 != "198.51.100.1" {
		t.Fatalf("IPv4-mapped address key = %q", v4)
	}
}

func TestRateLimiterBoundsClientTable(t *testing.T) {
	limiter := newRateLimiter(60, 2, nil)
	limiter.maxClients = 3
	now := time.Now()
	for _, key := range []string{"a", "b", "c"} {
		if !limiter.allow(key, now) {
			t.Fatalf("%s should be allowed", key)
		}
	}
	if limiter.allow("d", now) {
		t.Fatal("new client should be refused while the table is full of active clients")
	}
	if !limiter.allow("a", now.Add(500*time.Millisecond)) {
		t.Fatal("known client should still be served")
	}
	// Once the other buckets have fully refilled they are dropped and the
	// new client fits.
	if !limiter.allow("d", now.Add(3*time.Second)) {
		t.Fatal("new client should be allowed after idle buckets are trimmed")
	}
	if len(limiter.clients) > 3 {
		t.Fatalf("client table grew to %d", len(limiter.clients))
	}
}
