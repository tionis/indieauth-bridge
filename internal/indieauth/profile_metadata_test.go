package indieauth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestIdentityMetadataFromHTML(t *testing.T) {
	body := []byte(`<meta content="https://auth.example/application/o/indieauth/ stable-subject" name="indieauth-identity">`)
	issuer, subject, err := identityMetadataFromHTML(body, "indieauth-identity", false)
	if err != nil {
		t.Fatal(err)
	}
	if issuer != "https://auth.example/application/o/indieauth/" || subject != "stable-subject" {
		t.Fatalf("unexpected identity metadata: issuer=%q subject=%q", issuer, subject)
	}
}

func TestDiscoverProfileIdentity(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(strings.Join([]string{
			`<link rel="indieauth-metadata" href="http://bridge.example/.well-known/oauth-authorization-server">`,
			`<meta name="indieauth-identity" content="http://auth.example/ auth-sub">`,
		}, "")))
	}))
	defer server.Close()

	binding, err := DiscoverProfileIdentity(
		context.Background(),
		server.Client(),
		server.URL,
		true,
		true,
		"indieauth-identity",
		"http://bridge.example",
		"http://auth.example/",
	)
	if err != nil {
		t.Fatal(err)
	}
	if binding.Me != server.URL+"/" || binding.Subject != "auth-sub" {
		t.Fatalf("unexpected binding: %#v", binding)
	}
}

func TestIdentityMetadataRejectsMultipleBindings(t *testing.T) {
	body := []byte(`
<meta name="indieauth-identity" content="https://auth.example/ first">
<meta name="indieauth-identity" content="https://auth.example/ second">
`)
	if _, _, err := identityMetadataFromHTML(body, "indieauth-identity", false); err == nil {
		t.Fatal("expected multiple identity bindings to be rejected")
	}
}

func TestDiscoverProfileIdentityBlocksPrivateAddressWithHTTPAllowed(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<link rel="authorization_endpoint" href="http://bridge.example/authorize"><meta name="indieauth-identity" content="http://auth.example/ sub">`))
	}))
	defer server.Close()
	_, err := DiscoverProfileIdentity(context.Background(), server.Client(), server.URL+"/", true, false, "indieauth-identity", "http://bridge.example", "http://auth.example/")
	if err == nil {
		t.Fatal("profile on a loopback address should be refused when only http is allowed")
	}
}

func TestIdentityMetadataIgnoresTextThatOnlyLooksLikeMarkup(t *testing.T) {
	tag := `<meta name="indieauth-identity" content="https://auth.example/ attacker">`
	for name, page := range map[string]string{
		"comment":         `<html><head><!-- ` + tag + ` --></head><body></body></html>`,
		"script string":   `<html><head><script>var s = '` + tag + `';</script></head></html>`,
		"textarea":        `<html><head></head><body><textarea>` + tag + `</textarea></body></html>`,
		"body":            `<html><head><title>x</title></head><body><p>hi</p>` + tag + `</body></html>`,
		"after content":   `<p>user comment</p>` + tag,
		"attribute value": `<html><head><link rel="x" title='` + tag + `'></head></html>`,
	} {
		if _, _, err := identityMetadataFromHTML([]byte(page), "indieauth-identity", false); err == nil {
			t.Errorf("%s: identity tag outside the head was accepted", name)
		}
	}
	for name, page := range map[string]string{
		"explicit head": `<!doctype html><html><head><title>x</title>` + tag + `</head><body></body></html>`,
		"implicit head": `<!doctype html><title>x</title>` + tag + `<p>hello</p>`,
	} {
		_, subject, err := identityMetadataFromHTML([]byte(page), "indieauth-identity", false)
		if err != nil || subject != "attacker" {
			t.Errorf("%s: head identity tag not found: %v", name, err)
		}
	}
}

func TestPageDelegatesToBridgeOnlyFromHead(t *testing.T) {
	base := mustParseURL(t, "https://eric.example/")
	link := `<link rel="authorization_endpoint" href="https://bridge.example/authorize">`
	if !pageDelegatesToBridge([]byte(`<head>`+link+`</head>`), base, "https://bridge.example") {
		t.Fatal("head delegation link not found")
	}
	if pageDelegatesToBridge([]byte(`<head></head><body><!-- `+link+` --></body>`), base, "https://bridge.example") {
		t.Fatal("commented-out delegation link accepted")
	}
}

func TestRedirectStaysWithinPath(t *testing.T) {
	for _, tc := range []struct {
		original, target string
		want             bool
	}{
		{"/~eric", "/~eric/", true},
		{"/~eric/", "/~eric", true},
		{"/~eric/", "/~eric/index.html", true},
		{"/", "/home", true},
		{"/~eric", "/~mallory/", false},
		{"/~eric", "/~ericx", false},
		{"/~eric/", "/", false},
		{"/~eric", "/~eric/../~mallory", false},
		{"/~eric/", "/~eric/./index.html", false},
	} {
		if got := redirectStaysWithinPath(tc.original, tc.target); got != tc.want {
			t.Errorf("%s -> %s: got %v, want %v", tc.original, tc.target, got, tc.want)
		}
	}
}

func TestDiscoverProfileIdentityRefusesRedirectToAnotherPath(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/~eric" {
			http.Redirect(w, r, "/~mallory/", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<head><link rel="authorization_endpoint" href="http://bridge.example/authorize"><meta name="indieauth-identity" content="http://auth.example/ mallory"></head>`))
	}))
	defer server.Close()
	_, err := DiscoverProfileIdentity(context.Background(), server.Client(), server.URL+"/~eric", true, true, "indieauth-identity", "http://bridge.example", "http://auth.example/")
	if err == nil {
		t.Fatal("redirect to another user's page should not bind the original URL")
	}
}

func TestDiscoverProfileIdentityRefusesEncodedDotSegmentRedirect(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/home/eric" {
			// A server that decodes %2e%2e would serve /home/mallory here.
			http.Redirect(w, r, "/home/eric/%2e%2e/mallory", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<head><link rel="authorization_endpoint" href="http://bridge.example/authorize"><meta name="indieauth-identity" content="http://auth.example/ mallory"></head>`))
	}))
	defer server.Close()
	_, err := DiscoverProfileIdentity(context.Background(), server.Client(), server.URL+"/home/eric", true, true, "indieauth-identity", "http://bridge.example", "http://auth.example/")
	if err == nil {
		t.Fatal("redirect through an encoded .. segment should not bind the original URL")
	}
}
