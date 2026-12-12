package indieauth

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestValidateClientRedirectWithJSONMetadata(t *testing.T) {
	redirectTarget := httptest.NewServer(http.NotFoundHandler())
	defer redirectTarget.Close()
	client := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"redirect_uris":["` + redirectTarget.URL + `/cb"]}`))
	}))
	defer client.Close()

	err := ValidateClientRedirect(context.Background(), client.Client(), client.URL+"/app", redirectTarget.URL+"/cb", true, true, true)
	if err != nil {
		t.Fatalf("expected metadata redirect to be accepted: %v", err)
	}
}

func TestValidateClientRedirectWithHTMLMetadata(t *testing.T) {
	redirectTarget := httptest.NewServer(http.NotFoundHandler())
	defer redirectTarget.Close()
	client := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><head><link rel="redirect_uri" href="` + redirectTarget.URL + `/cb"></head></html>`))
	}))
	defer client.Close()

	err := ValidateClientRedirect(context.Background(), client.Client(), client.URL+"/app", redirectTarget.URL+"/cb", true, true, true)
	if err != nil {
		t.Fatalf("expected HTML metadata redirect to be accepted: %v", err)
	}
}

func TestValidateClientRedirectRejectsUndeclaredMetadata(t *testing.T) {
	client := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"redirect_uris":["` + "http://" + r.Host + `/other"]}`))
	}))
	defer client.Close()

	err := ValidateClientRedirect(context.Background(), client.Client(), client.URL+"/app", "http://other.example/cb", true, true, true)
	if err == nil {
		t.Fatal("expected undeclared redirect to be rejected")
	}
}

func TestValidateMetadataFetchTargetBlocksPrivateAddresses(t *testing.T) {
	u := mustParseURL(t, "https://127.0.0.1/client")
	if err := validateMetadataFetchTarget(context.Background(), u, false); err == nil {
		t.Fatal("expected private metadata target to be blocked")
	}
	if err := validateMetadataFetchTarget(context.Background(), u, true); err != nil {
		t.Fatalf("dev/private metadata target should be allowed when requested: %v", err)
	}
}

func TestUnsafeMetadataIP(t *testing.T) {
	if !isUnsafeMetadataIP(net.ParseIP("10.0.0.1")) {
		t.Fatal("private IP should be unsafe")
	}
	if !isUnsafeMetadataIP(net.ParseIP("169.254.169.254")) {
		t.Fatal("link-local IP should be unsafe")
	}
	if !isUnsafeMetadataIP(net.ParseIP("100.100.100.200")) {
		t.Fatal("carrier-grade NAT and cloud metadata addresses should be unsafe")
	}
	if isUnsafeMetadataIP(net.ParseIP("203.0.113.1")) {
		t.Fatal("documentation public IP should not be treated as unsafe")
	}
}

func TestUnsafeMetadataIPCoversReservedAndTranslatedRanges(t *testing.T) {
	for _, raw := range []string{
		"0.0.0.0", "0.1.2.3", "127.0.0.2", "192.0.0.8", "198.18.0.1", "240.0.0.1", "255.255.255.255",
		"::ffff:127.0.0.1", "::ffff:10.0.0.1", "::1", "::",
		"64:ff9b::a00:1", // NAT64 for 10.0.0.1
		"2002:a00:1::1",  // 6to4 for 10.0.0.1
		"2001:0:4136::1", // Teredo
		"fd00::1", "fe80::1", "ff02::1",
	} {
		if !isUnsafeMetadataIP(net.ParseIP(raw)) {
			t.Errorf("%s should be unsafe", raw)
		}
	}
	for _, raw := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "::ffff:8.8.8.8"} {
		if isUnsafeMetadataIP(net.ParseIP(raw)) {
			t.Errorf("%s should be allowed", raw)
		}
	}
}

func TestClientMetadataFetchBlocksPrivateAddressWithHTTPAllowed(t *testing.T) {
	// require_https: false allows http:// URLs but must not open private
	// addresses: the httptest server listens on 127.0.0.1.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"redirect_uris":["http://other.example/cb"]}`))
	}))
	defer server.Close()
	_, err := DiscoverClientRedirectURIs(context.Background(), server.Client(), server.URL+"/app", true, false)
	if err == nil {
		t.Fatal("client metadata on a loopback address should be refused")
	}
}

func TestMetadataRedirectGuardRefusesHTTPHopWhenHTTPSRequired(t *testing.T) {
	guard := metadataRedirectGuard(false, true)
	req := httptest.NewRequest(http.MethodGet, "http://client.example/next", nil)
	if err := guard(req, nil); err == nil {
		t.Fatal("redirect to http should be refused when https is required")
	}
}

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
