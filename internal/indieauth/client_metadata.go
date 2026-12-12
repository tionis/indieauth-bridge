package indieauth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/eric/indieauth-bridge/internal/security"
)

var (
	linkTagRe = regexp.MustCompile(`(?is)<link\s+[^>]*>`)
	attrRe    = regexp.MustCompile(`(?is)(rel|href)\s*=\s*["']([^"']+)["']`)
)

type ClientMetadata struct {
	RedirectURIs []string `json:"redirect_uris"`
	RedirectURI  string   `json:"redirect_uri"`
}

func ValidateClientRedirect(ctx context.Context, httpClient *http.Client, clientID, redirectURI string, allowHTTP, allowPrivate, discoveryEnabled bool) error {
	if err := security.ValidateRedirectURI(clientID, redirectURI, allowHTTP); err == nil {
		return nil
	}
	if !discoveryEnabled {
		return errors.New("redirect_uri must have the same origin as client_id")
	}
	uris, err := DiscoverClientRedirectURIs(ctx, httpClient, clientID, allowHTTP, allowPrivate)
	if err != nil {
		return err
	}
	requested, err := normalizedRedirect(redirectURI, allowHTTP)
	if err != nil {
		return err
	}
	for _, discovered := range uris {
		normalized, err := normalizedRedirect(discovered, allowHTTP)
		if err == nil && normalized == requested {
			return nil
		}
	}
	return errors.New("redirect_uri is not declared by client metadata")
}

func DiscoverClientRedirectURIs(ctx context.Context, httpClient *http.Client, clientID string, allowHTTP, allowPrivate bool) ([]string, error) {
	clientURL, err := security.ValidateHTTPSURL(clientID, allowHTTP)
	if err != nil {
		return nil, err
	}
	// SafeHTTPClient re-checks every resolved address when it connects, so a
	// DNS answer that changes after validation cannot reach a private address.
	httpClient, err = SafeHTTPClient(ctx, httpClient, clientURL, allowPrivate, true)
	if err != nil {
		return nil, err
	}
	httpClient.CheckRedirect = metadataRedirectGuard(allowHTTP, allowPrivate)
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, clientURL.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json, text/html;q=0.9")
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, errors.New("client metadata could not be fetched")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	if err != nil {
		return nil, err
	}
	if uris := redirectURIsFromJSON(body); len(uris) > 0 {
		return resolveRedirectURIs(clientURL, uris), nil
	}
	if uris := redirectURIsFromHTML(body); len(uris) > 0 {
		return resolveRedirectURIs(clientURL, uris), nil
	}
	return nil, errors.New("client metadata did not declare redirect_uri")
}

// metadataRedirectGuard lets client metadata redirect to another origin, as
// long as each hop uses an allowed scheme and resolves to an allowed address.
func metadataRedirectGuard(allowHTTP, allowPrivate bool) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		if _, err := security.ValidateHTTPSURL(req.URL.String(), allowHTTP); err != nil {
			return err
		}
		return validateMetadataFetchTarget(req.Context(), req.URL, allowPrivate)
	}
}

func validateMetadataFetchTarget(ctx context.Context, u *url.URL, allowPrivate bool) error {
	if allowPrivate {
		return nil
	}
	host := u.Hostname()
	if host == "" {
		return errors.New("client metadata host is invalid")
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return err
	}
	if len(ips) == 0 {
		return errors.New("client metadata host did not resolve")
	}
	for _, addr := range ips {
		if isUnsafeMetadataIP(addr.IP) {
			return errors.New("client metadata host resolves to a private or local address")
		}
	}
	return nil
}

// nonPublicPrefixes are address blocks the bridge must never fetch from:
// they are local, private, reserved, or translate to IPv4 addresses that
// could be private (NAT64, 6to4, Teredo).
var nonPublicPrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, raw := range []string{
		"0.0.0.0/8",      // "this network"; 0.0.0.0 reaches localhost
		"10.0.0.0/8",     // private
		"100.64.0.0/10",  // carrier-grade NAT, some cloud metadata
		"127.0.0.0/8",    // loopback
		"169.254.0.0/16", // link-local, cloud metadata
		"172.16.0.0/12",  // private
		"192.0.0.0/24",   // IETF protocol assignments
		"192.168.0.0/16", // private
		"198.18.0.0/15",  // benchmarking, used inside some networks
		"224.0.0.0/4",    // multicast
		"240.0.0.0/4",    // reserved, includes broadcast
		"::/128",         // unspecified
		"::1/128",        // loopback
		"64:ff9b::/96",   // NAT64
		"64:ff9b:1::/48", // local-use NAT64
		"100::/64",       // discard
		"2001::/32",      // Teredo
		"2002::/16",      // 6to4
		"fc00::/7",       // unique local
		"fe80::/10",      // link-local
		"ff00::/8",       // multicast
	} {
		out = append(out, netip.MustParsePrefix(raw))
	}
	return out
}()

func isUnsafeMetadataIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	// Check IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) as IPv4.
	addr = addr.Unmap()
	for _, prefix := range nonPublicPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func redirectURIsFromJSON(body []byte) []string {
	var metadata ClientMetadata
	if err := json.Unmarshal(body, &metadata); err != nil {
		return nil
	}
	uris := append([]string{}, metadata.RedirectURIs...)
	if metadata.RedirectURI != "" {
		uris = append(uris, metadata.RedirectURI)
	}
	return uris
}

func redirectURIsFromHTML(body []byte) []string {
	var out []string
	for _, tag := range linkTagRe.FindAll(body, -1) {
		attrs := map[string]string{}
		for _, match := range attrRe.FindAllSubmatch(tag, -1) {
			attrs[strings.ToLower(string(match[1]))] = string(match[2])
		}
		if !relContains(attrs["rel"], "redirect_uri") || attrs["href"] == "" {
			continue
		}
		out = append(out, attrs["href"])
	}
	return out
}

func relContains(rel, want string) bool {
	for _, part := range strings.Fields(rel) {
		if strings.EqualFold(part, want) {
			return true
		}
	}
	return false
}

func resolveRedirectURIs(base *url.URL, uris []string) []string {
	out := make([]string, 0, len(uris))
	for _, raw := range uris {
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil || u.String() == "" {
			continue
		}
		if !u.IsAbs() {
			u = base.ResolveReference(u)
		}
		out = append(out, u.String())
	}
	return out
}

func normalizedRedirect(raw string, allowHTTP bool) (string, error) {
	u, err := security.ValidateHTTPSURL(raw, allowHTTP)
	if err != nil {
		return "", err
	}
	if u.Fragment != "" {
		return "", errors.New("redirect_uri must not contain a fragment")
	}
	return u.String(), nil
}
