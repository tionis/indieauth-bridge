package indieauth

import (
	"net/url"
	"strings"
	"testing"
)

func FuzzProfileHTML(f *testing.F) {
	for _, seed := range []string{
		`<head><meta name="indieauth-identity" content="https://auth.example/ eric"></head>`,
		`<!-- <meta name="indieauth-identity" content="https://auth.example/ eric"> -->`,
		`<html><head><link rel="authorization_endpoint" href="/authorize"><title><meta></title></head><body>`,
		`<head><script><meta name="indieauth-identity" content="x y"></script><noscript><meta name=a></noscript>`,
		"<head><meta name=\"indieauth-identity\" content=\"https://auth.example/ \x00\">",
		`<svg><meta name="indieauth-identity" content="https://auth.example/ eric"></svg>`,
	} {
		f.Add([]byte(seed))
	}
	base, _ := url.Parse("https://eric.example/")
	f.Fuzz(func(t *testing.T, body []byte) {
		tags := scanLinkAndMetaTags(body)
		for _, tag := range tags {
			if tag.Name != "meta" && tag.Name != "link" {
				t.Fatalf("unexpected tag %q", tag.Name)
			}
		}
		issuer, subject, err := identityMetadataFromHTML(body, "indieauth-identity", false)
		if err == nil {
			if !strings.HasPrefix(issuer, "https://") || subject == "" || strings.ContainsAny(subject, " \t\r\n") {
				t.Fatalf("accepted identity %q %q", issuer, subject)
			}
		}
		_ = pageDelegatesToBridge(body, base, "https://bridge.example")
		_ = linksFromHTML(body, base)
		_ = redirectURIsFromHTML(body)
	})
}

func FuzzRedirectStaysWithinPath(f *testing.F) {
	f.Add("/~eric", "/~eric/")
	f.Add("/~eric", "/~eric/../~mallory")
	f.Add("/", "/x")
	f.Fuzz(func(t *testing.T, original, target string) {
		if !redirectStaysWithinPath(original, target) {
			return
		}
		trimmed := strings.TrimSuffix(original, "/")
		if target != original && target != trimmed && target != trimmed+"/" && !strings.HasPrefix(target, trimmed+"/") {
			t.Fatalf("%q -> %q allowed outside the path", original, target)
		}
		for _, segment := range strings.Split(strings.TrimPrefix(target, original), "/") {
			if segment == ".." {
				t.Fatalf("%q -> %q allowed with a .. segment", original, target)
			}
		}
	})
}

func FuzzProfileJSONForScope(f *testing.F) {
	f.Add([]byte(`{"name":"Eric","email":"e@example.test","url":"https://e.example/"}`), "profile")
	f.Add([]byte(`{"email":"e@example.test"}`), "email")
	f.Add([]byte(`null`), "profile email")
	f.Fuzz(func(t *testing.T, profile []byte, scope string) {
		out, err := ProfileJSONForScope(profile, scope)
		if err != nil {
			return
		}
		hasProfile := false
		for _, s := range strings.Fields(scope) {
			if s == "profile" {
				hasProfile = true
			}
		}
		if !hasProfile && len(out) > 0 && string(out) != "null" {
			t.Fatalf("profile released without profile scope: %q", out)
		}
	})
}
