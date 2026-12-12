package indieauth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/eric/indieauth-bridge/internal/security"
)

const profileMetadataLimit = 256 * 1024

type ProfileIdentityBinding struct {
	Me      string
	Issuer  string
	Subject string
}

// DiscoverProfileIdentity fetches a profile URL and resolves the OIDC identity
// that the page explicitly delegates to this bridge.
func DiscoverProfileIdentity(
	ctx context.Context,
	httpClient *http.Client,
	me string,
	allowHTTP bool,
	allowPrivate bool,
	metadataName string,
	bridgePublicURL string,
	expectedIssuer string,
) (ProfileIdentityBinding, error) {
	profileURL, err := security.ValidateHTTPSURL(me, allowHTTP)
	if err != nil {
		return ProfileIdentityBinding{}, err
	}
	profileURL.Fragment = ""
	if profileURL.Path == "" {
		profileURL.Path = "/"
	}
	httpClient, err = SafeHTTPClient(ctx, httpClient, profileURL, allowPrivate, true)
	if err != nil {
		return ProfileIdentityBinding{}, err
	}
	// The identity found is bound to the original URL, so a redirect may only
	// move within that URL's own path (for example /~eric to /~eric/). On a
	// shared host, /~eric redirecting to /~mallory must not bind /~eric to
	// Mallory's identity.
	sameOriginGuard := httpClient.CheckRedirect
	httpClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if !redirectStaysWithinPath(profileURL.Path, req.URL.Path) {
			return errors.New("profile redirects must stay within the profile URL's path")
		}
		return sameOriginGuard(req, via)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, profileURL.String(), nil)
	if err != nil {
		return ProfileIdentityBinding{}, err
	}
	req.Header.Set("Accept", "text/html")
	resp, err := httpClient.Do(req)
	if err != nil {
		return ProfileIdentityBinding{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ProfileIdentityBinding{}, errors.New("profile page could not be fetched")
	}
	if contentType := strings.ToLower(resp.Header.Get("Content-Type")); contentType != "" && !strings.Contains(contentType, "text/html") {
		return ProfileIdentityBinding{}, errors.New("profile page is not HTML")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, profileMetadataLimit+1))
	if err != nil {
		return ProfileIdentityBinding{}, err
	}
	if len(body) > profileMetadataLimit {
		return ProfileIdentityBinding{}, errors.New("profile page is too large")
	}
	if !pageDelegatesToBridge(body, profileURL, bridgePublicURL) {
		return ProfileIdentityBinding{}, errors.New("profile page does not delegate IndieAuth to this bridge")
	}
	issuer, subject, err := identityMetadataFromHTML(body, metadataName, allowHTTP)
	if err != nil {
		return ProfileIdentityBinding{}, err
	}
	if issuer != expectedIssuer {
		return ProfileIdentityBinding{}, errors.New("profile identity issuer does not match the configured backend")
	}
	canonicalMe, err := security.CanonicalURL(profileURL.String())
	if err != nil {
		return ProfileIdentityBinding{}, err
	}
	return ProfileIdentityBinding{Me: canonicalMe, Issuer: issuer, Subject: subject}, nil
}

// redirectStaysWithinPath reports whether target is original itself, below
// it, or original with a trailing slash added or removed. Both are decoded
// paths. The HTTP client removes literal dot segments from redirect targets
// but not encoded ones such as %2e%2e, which a server may still treat as
// "..", so any dot segment left in target is refused.
func redirectStaysWithinPath(original, target string) bool {
	for _, segment := range strings.Split(target, "/") {
		if segment == "." || segment == ".." {
			return false
		}
	}
	trimmed := strings.TrimSuffix(original, "/")
	return target == original ||
		target == trimmed ||
		target == trimmed+"/" ||
		strings.HasPrefix(target, trimmed+"/")
}

// SafeHTTPClient returns a copy of base that can only connect to the validated
// public target. DNS is resolved again inside DialContext so a DNS rebinding
// between validation and connection cannot reach a private address.
func SafeHTTPClient(
	ctx context.Context,
	base *http.Client,
	original *url.URL,
	allowPrivate bool,
	allowSameOriginRedirects bool,
) (*http.Client, error) {
	if err := validateMetadataFetchTarget(ctx, original, allowPrivate); err != nil {
		return nil, err
	}
	if base == nil {
		base = &http.Client{Timeout: 5 * time.Second}
	}
	client := *base
	if !allowPrivate {
		var transport *http.Transport
		if configured, ok := base.Transport.(*http.Transport); ok {
			transport = configured.Clone()
		} else {
			transport = http.DefaultTransport.(*http.Transport).Clone()
		}
		transport.Proxy = nil
		dialer := &net.Dialer{Timeout: 5 * time.Second}
		transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			var lastErr error
			for _, address := range addresses {
				if isUnsafeMetadataIP(address.IP) {
					continue
				}
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(address.IP.String(), port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, errors.New("profile host has no safe addresses")
		}
		client.Transport = transport
	}
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if !allowSameOriginRedirects {
			return errors.New("redirects are not allowed")
		}
		if len(via) >= 3 {
			return errors.New("too many redirects")
		}
		if !security.SameOrigin(original, req.URL) {
			return errors.New("redirects must remain on the same origin")
		}
		return validateMetadataFetchTarget(req.Context(), req.URL, allowPrivate)
	}
	return &client, nil
}

// identityMetadataFromHTML reads the identity <meta> tag. Only tags in the
// document head count, so content a page shows in its body cannot claim it.
func identityMetadataFromHTML(body []byte, metadataName string, allowHTTP bool) (string, string, error) {
	var found []string
	for _, tag := range scanLinkAndMetaTags(body) {
		if tag.Name != "meta" || !tag.InHead || !strings.EqualFold(tag.Attrs["name"], metadataName) {
			continue
		}
		if value := strings.TrimSpace(tag.Attrs["content"]); value != "" {
			found = append(found, value)
		}
	}
	if len(found) == 0 {
		return "", "", fmt.Errorf("profile page does not contain %q metadata", metadataName)
	}
	if len(found) > 1 {
		return "", "", fmt.Errorf("profile page contains multiple %q metadata tags", metadataName)
	}
	parts := strings.Fields(found[0])
	if len(parts) != 2 {
		return "", "", fmt.Errorf("%q metadata must contain an issuer and subject", metadataName)
	}
	issuerURL, err := security.ValidateHTTPSURL(parts[0], allowHTTP)
	if err != nil {
		return "", "", fmt.Errorf("profile identity issuer: %w", err)
	}
	issuer := issuerURL.String()
	if subject := strings.TrimSpace(parts[1]); subject == "" || len(subject) > 512 {
		return "", "", errors.New("profile identity subject is invalid")
	}
	return issuer, parts[1], nil
}

func pageDelegatesToBridge(body []byte, base *url.URL, bridgePublicURL string) bool {
	bridge := strings.TrimRight(bridgePublicURL, "/")
	wanted := map[string]string{
		"indieauth-metadata":     bridge + "/.well-known/oauth-authorization-server",
		"authorization_endpoint": bridge + "/authorize",
	}
	for _, tag := range scanLinkAndMetaTags(body) {
		if tag.Name != "link" || !tag.InHead {
			continue
		}
		href := strings.TrimSpace(tag.Attrs["href"])
		if href == "" {
			continue
		}
		u, err := url.Parse(href)
		if err != nil {
			continue
		}
		if !u.IsAbs() {
			u = base.ResolveReference(u)
		}
		for rel, endpoint := range wanted {
			if relContains(tag.Attrs["rel"], rel) && u.String() == endpoint {
				return true
			}
		}
	}
	return false
}
