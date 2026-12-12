package security

import (
	"net/url"
	"strings"
	"testing"
)

func FuzzValidateProfileURL(f *testing.F) {
	for _, seed := range []string{
		"https://eric.example/", "https://eric.example/~eric/../x", "https://ERIC.example:443/",
		"https://eric.example/%2e%2e/", "https://[::1]/", "https://eric.example/#x", "https://eric.example/?a=b",
		"https://user@eric.example/", "https://eric.example/a/./b", "https://xn--ric-9la.example/",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		u, err := ValidateProfileURL(raw, false, false)
		if err != nil {
			return
		}
		if u.Scheme != "https" || u.Port() != "" || u.User != nil || strings.Contains(raw, "#") {
			t.Fatalf("accepted %q: scheme %q port %q user %v", raw, u.Scheme, u.Port(), u.User)
		}
		canonical, err := CanonicalURL(u.String())
		if err != nil {
			t.Fatalf("accepted %q but cannot canonicalise: %v", raw, err)
		}
		again, err := CanonicalURL(canonical)
		if err != nil || again != canonical {
			t.Fatalf("canonical form of %q is not stable: %q -> %q (%v)", raw, canonical, again, err)
		}
		if _, err := ValidateProfileURL(canonical, false, false); err != nil {
			t.Fatalf("canonical form %q of accepted %q is rejected: %v", canonical, raw, err)
		}
		parsed, _ := url.Parse(canonical)
		for _, segment := range strings.Split(parsed.Path, "/") {
			if segment == "." || segment == ".." {
				t.Fatalf("accepted %q has dot segment after decoding: %q", raw, parsed.Path)
			}
		}
	})
}

func FuzzOpen(f *testing.F) {
	secret := strings.Repeat("s", 32)
	sealed, _ := Seal(secret, PurposeTestClient, []byte("hello"))
	f.Add(sealed)
	f.Add("")
	f.Add("AAAA")
	f.Fuzz(func(t *testing.T, value string) {
		plaintext, err := Open(secret, PurposeSetupIdentity, value)
		if err == nil {
			t.Fatalf("opened %q under the wrong purpose: %q", value, plaintext)
		}
		_, _ = Open(secret, PurposeTestClient, value)
	})
}
