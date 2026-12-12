package bridgehttp

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// maxRateLimitClients caps the bucket table so a flood of distinct client
// keys cannot exhaust memory. When the table is full of recently active
// clients, new clients are refused until older entries age out.
const maxRateLimitClients = 100_000

type rateLimiter struct {
	mu         sync.Mutex
	clients    map[string]*bucket
	rate       float64
	burst      float64
	trusted    []*net.IPNet
	lastTrim   time.Time
	maxClients int
}

type bucket struct {
	tokens float64
	last   time.Time
}

func newRateLimiter(requestsPerMinute, burst int, trustedProxies []string) *rateLimiter {
	if requestsPerMinute <= 0 {
		requestsPerMinute = 60
	}
	if burst <= 0 {
		burst = 20
	}
	limiter := &rateLimiter{
		clients:    map[string]*bucket{},
		rate:       float64(requestsPerMinute) / 60,
		burst:      float64(burst),
		maxClients: maxRateLimitClients,
	}
	for _, raw := range trustedProxies {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if ip := net.ParseIP(raw); ip != nil {
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			limiter.trusted = append(limiter.trusted, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			continue
		}
		if _, network, err := net.ParseCIDR(raw); err == nil {
			limiter.trusted = append(limiter.trusted, network)
		}
	}
	return limiter
}

func (l *rateLimiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.lastTrim) > 5*time.Minute {
		l.trim(now)
	}
	b := l.clients[key]
	if b == nil {
		if len(l.clients) >= l.maxClients {
			l.trim(now)
			if len(l.clients) >= l.maxClients {
				return false
			}
		}
		l.clients[key] = &bucket{tokens: l.burst - 1, last: now}
		return true
	}
	elapsed := now.Sub(b.last).Seconds()
	b.tokens = minFloat(l.burst, b.tokens+elapsed*l.rate)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// trim drops buckets that have refilled completely; forgetting them changes
// nothing for the client. The caller holds l.mu.
func (l *rateLimiter) trim(now time.Time) {
	refill := time.Duration(l.burst / l.rate * float64(time.Second))
	for k, b := range l.clients {
		if now.Sub(b.last) > refill {
			delete(l.clients, k)
		}
	}
	l.lastTrim = now
}

// clientKey identifies the client a request is charged to. Behind trusted
// proxies it walks X-Forwarded-For from the right, skipping trusted proxy
// hops, and uses the first address a trusted proxy vouched for. Entries to
// the left of that come from the client itself and can be forged.
func (l *rateLimiter) clientKey(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	remoteIP := net.ParseIP(host)
	if remoteIP == nil {
		return host
	}
	client := remoteIP
	if l.proxyTrusted(remoteIP) {
		hops := forwardedFor(r)
		for i := len(hops) - 1; i >= 0; i-- {
			ip := net.ParseIP(hops[i])
			if ip == nil {
				break
			}
			client = ip
			if !l.proxyTrusted(ip) {
				break
			}
		}
	}
	return rateLimitKey(client)
}

// untrustedForwarding reports whether the request carries X-Forwarded-For
// from a peer that is not a trusted proxy, so the header is ignored.
func (l *rateLimiter) untrustedForwarding(r *http.Request) bool {
	if r.Header.Get("X-Forwarded-For") == "" {
		return false
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	return ip == nil || !l.proxyTrusted(ip)
}

// forwardedFor returns every X-Forwarded-For entry in order, across repeated
// headers.
func forwardedFor(r *http.Request) []string {
	var hops []string
	for _, header := range r.Header.Values("X-Forwarded-For") {
		for _, hop := range strings.Split(header, ",") {
			hops = append(hops, strings.TrimSpace(hop))
		}
	}
	return hops
}

// rateLimitKey groups IPv6 clients by /64, the smallest block usually
// assigned to one subscriber, so rotating addresses inside it does not
// yield fresh buckets.
func rateLimitKey(ip net.IP) string {
	if ip4 := ip.To4(); ip4 != nil {
		return ip4.String()
	}
	return (&net.IPNet{IP: ip.Mask(net.CIDRMask(64, 128)), Mask: net.CIDRMask(64, 128)}).String()
}

func (l *rateLimiter) proxyTrusted(ip net.IP) bool {
	for _, network := range l.trusted {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

func minFloat(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}
