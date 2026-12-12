package indieauth

import (
	"testing"

	"github.com/eric/indieauth-bridge/internal/backends"
	"github.com/eric/indieauth-bridge/internal/config"
)

func TestIdentityAllowed(t *testing.T) {
	profile := config.ProfileConfig{
		AllowedSubjects:  []string{"sub"},
		AllowedUsernames: []string{"eric"},
		AllowedEmails:    []string{"eric@example.org"},
		AllowedGroups:    []string{"indieauth"},
	}
	cases := []backends.Identity{
		{Subject: "sub"},
		{PreferredUsername: "Eric"},
		{Email: "ERIC@example.org", EmailVerified: true},
		{Groups: []string{"indieauth"}},
	}
	for _, identity := range cases {
		if !IdentityAllowed(profile, identity) {
			t.Fatalf("expected identity to be allowed: %+v", identity)
		}
	}
	if IdentityAllowed(profile, backends.Identity{Subject: "other", Email: "other@example.org"}) {
		t.Fatal("unexpected identity allowed")
	}
}

func TestIdentityAllowedRejectsUnverifiedEmail(t *testing.T) {
	profile := config.ProfileConfig{AllowedEmails: []string{"eric@example.org"}}
	if IdentityAllowed(profile, backends.Identity{Subject: "attacker", Email: "eric@example.org"}) {
		t.Fatal("unverified email accepted")
	}
	if IdentityAllowed(profile, backends.Identity{Subject: "attacker", Email: "eric@example.org", EmailVerified: false}) {
		t.Fatal("email_verified=false accepted")
	}
}

func TestIdentityAllowedRejectsUnicodeFoldingLookalikes(t *testing.T) {
	profile := config.ProfileConfig{
		AllowedUsernames: []string{"kris"},
		AllowedEmails:    []string{"kris@example.org"},
	}
	for _, identity := range []backends.Identity{
		{Subject: "a", PreferredUsername: "\u212aris"},                      // Kelvin sign
		{Subject: "b", Username: "kri\u017f"},                               // long s
		{Subject: "c", Email: "\u212aris@example.org", EmailVerified: true}, // Kelvin sign
		{Subject: "d", Email: "kri\u017f@example.org", EmailVerified: true}, // long s
	} {
		if IdentityAllowed(profile, identity) {
			t.Fatalf("look-alike identity accepted: %+v", identity)
		}
	}
	if !IdentityAllowed(profile, backends.Identity{PreferredUsername: "KRIS"}) {
		t.Fatal("ASCII case-insensitive username rejected")
	}
}

func TestProfileJSONForScope(t *testing.T) {
	full := []byte(`{"url":"https://eric.example/","name":"Eric","email":"eric@example.org"}`)
	for _, tc := range []struct {
		scope string
		want  string
	}{
		{scope: "", want: ""},
		{scope: "email", want: ""},
		{scope: "profile", want: `{"name":"Eric","url":"https://eric.example/"}`},
		{scope: "profile email", want: `{"email":"eric@example.org","name":"Eric","url":"https://eric.example/"}`},
	} {
		got, err := ProfileJSONForScope(full, tc.scope)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != tc.want {
			t.Fatalf("scope %q: got %s, want %s", tc.scope, got, tc.want)
		}
	}
}

func TestScopeAllowed(t *testing.T) {
	if !ScopeAllowed("") || !ScopeAllowed("profile email") {
		t.Fatal("expected supported scopes")
	}
	if ScopeAllowed("profile create") {
		t.Fatal("unsupported scope accepted")
	}
}
