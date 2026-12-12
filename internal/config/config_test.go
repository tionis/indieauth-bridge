package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadConfigAndEnvOverride(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	err := os.WriteFile(path, []byte(`
server:
  listen: ":8080"
  public_url: "https://bridge.example"
security:
  cookie_secret: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  dev_mode: false
profiles:
  - me: "https://eric.example"
    backend: "authentik"
    allowed_subjects: ["sub"]
backends:
  authentik:
    type: "authentik"
    issuer: "https://auth.example/application/o/indieauth/"
    client_id: "client"
    client_secret: "secret"
    redirect_uri: "https://bridge.example/auth/callback"
storage:
  type: "sqlite"
  path: "/data/bridge.db"
`), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("IAB_SERVER_LISTEN", ":9090")
	t.Setenv("IAB_BACKENDS_AUTHENTIK_CLIENT_ID", "override")
	t.Setenv("IAB_SECURITY_CONSENT_REQUIRED", "false")
	t.Setenv("IAB_RATE_LIMIT_BURST", "7")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Listen != ":9090" {
		t.Fatalf("listen override not applied: %s", cfg.Server.Listen)
	}
	if cfg.Backends["authentik"].ClientID != "override" {
		t.Fatalf("backend override not applied")
	}
	if cfg.Security.ConsentRequired {
		t.Fatalf("consent override not applied")
	}
	if cfg.RateLimit.Burst != 7 {
		t.Fatalf("rate limit override not applied")
	}
	if cfg.Security.CodeTTL.Duration != 5*time.Minute {
		t.Fatalf("default code ttl changed: %s", cfg.Security.CodeTTL)
	}
	if cfg.Profiles[0].Me != "https://eric.example/" {
		t.Fatalf("profile URL not canonicalized: %s", cfg.Profiles[0].Me)
	}
}

func TestRejectWeakCookieSecretOutsideDev(t *testing.T) {
	cfg := Default()
	cfg.Server.PublicURL = "https://bridge.example"
	cfg.Security.CookieSecret = "change-me"
	cfg.Profiles = []ProfileConfig{{Me: "https://eric.example/", Backend: "authentik", AllowedSubjects: []string{"sub"}}}
	cfg.Backends = map[string]BackendConfig{"authentik": {
		Type: "authentik", Issuer: "https://auth.example/", ClientID: "id", ClientSecret: "secret", RedirectURI: "https://bridge.example/auth/callback",
	}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected weak secret rejection")
	}
	for _, weak := range []string{"", "short", "replace-with-at-least-32-random-bytes"} {
		cfg.Security.DevMode = false
		cfg.Security.CookieSecret = weak
		if err := cfg.Validate(); err == nil {
			t.Fatalf("weak secret %q should be rejected outside dev mode", weak)
		}
	}
	cfg.Security.DevMode = true
	cfg.Security.CookieSecret = "change-me"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("dev mode should replace a placeholder secret: %v", err)
	}
	if !cfg.Security.CookieSecretGenerated || cfg.Security.CookieSecret == "change-me" || len(cfg.Security.CookieSecret) < 32 {
		t.Fatalf("dev mode should use a random secret instead of the placeholder, got %q", cfg.Security.CookieSecret)
	}
}

func TestDynamicProfilesAllowEmptyStaticProfileList(t *testing.T) {
	cfg := Default()
	cfg.Server.PublicURL = "https://bridge.example"
	cfg.Security.CookieSecret = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	cfg.DynamicProfiles.Enabled = true
	cfg.DynamicProfiles.Backend = "authentik"
	cfg.Backends = map[string]BackendConfig{"authentik": {
		Type: "authentik", Issuer: "https://auth.example/", ClientID: "id", ClientSecret: "secret", RedirectURI: "https://bridge.example/auth/callback",
	}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("dynamic-only configuration should be valid: %v", err)
	}
	if cfg.DynamicProfiles.MetadataName != "indieauth-identity" {
		t.Fatalf("unexpected metadata name: %s", cfg.DynamicProfiles.MetadataName)
	}
}

func TestManagedProfilesAllowEmptyOtherProfileLists(t *testing.T) {
	cfg := Default()
	cfg.Server.PublicURL = "https://bridge.example"
	cfg.Security.CookieSecret = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	cfg.ManagedProfiles.Enabled = true
	cfg.Backends = map[string]BackendConfig{"authentik": {
		Type: "authentik", Issuer: "https://auth.example/", ClientID: "id", ClientSecret: "secret", RedirectURI: "https://bridge.example/auth/callback",
	}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("managed-only configuration should be valid: %v", err)
	}
	if cfg.ManagedProfiles.Backend != "authentik" {
		t.Fatalf("unexpected managed backend: %s", cfg.ManagedProfiles.Backend)
	}
}

func TestRejectBackendCallbackOffPublicOrigin(t *testing.T) {
	cfg := Default()
	cfg.Server.PublicURL = "https://bridge.example"
	cfg.Security.CookieSecret = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	cfg.Profiles = []ProfileConfig{{Me: "https://eric.example/", Backend: "authentik", AllowedSubjects: []string{"sub"}}}
	cfg.Backends = map[string]BackendConfig{"authentik": {
		Type: "authentik", Issuer: "https://auth.example/", ClientID: "id", ClientSecret: "secret", RedirectURI: "https://other.example/auth/callback",
	}}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "same origin as server.public_url") {
		t.Fatalf("expected callback origin rejection, got %v", err)
	}
}

func TestAuditRetentionDefaultAndValidation(t *testing.T) {
	cfg := Default()
	cfg.Server.PublicURL = "https://bridge.example"
	cfg.Security.CookieSecret = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	cfg.Profiles = []ProfileConfig{{Me: "https://eric.example/", Backend: "authentik", AllowedSubjects: []string{"sub"}}}
	cfg.Backends = map[string]BackendConfig{"authentik": {
		Type: "authentik", Issuer: "https://auth.example/", ClientID: "id", ClientSecret: "secret", RedirectURI: "https://bridge.example/auth/callback",
	}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.Storage.AuditRetention.Duration != 90*24*time.Hour {
		t.Fatalf("unexpected default audit retention %s", cfg.Storage.AuditRetention)
	}
	cfg.Storage.AuditRetention.Duration = 0
	if err := cfg.Validate(); err == nil {
		t.Fatal("zero audit retention should be rejected")
	}
}

func TestManagedProfileConfigValidation(t *testing.T) {
	base := func() Config {
		cfg := Default()
		cfg.Server.PublicURL = "https://bridge.example"
		cfg.Security.CookieSecret = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		cfg.ManagedProfiles.Enabled = true
		cfg.Backends = map[string]BackendConfig{"authentik": {
			Type: "authentik", Issuer: "https://auth.example/", ClientID: "id", ClientSecret: "secret", RedirectURI: "https://bridge.example/auth/callback",
		}}
		return cfg
	}
	cfg := base()
	cfg.ManagedProfiles.ReservedHandles = map[string]string{"eric": "sub"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid reserved handle rejected: %v", err)
	}
	for _, reserved := range []map[string]string{{"Eric": "sub"}, {"-eric": "sub"}, {"eric": ""}, {"e/ric": "sub"}} {
		cfg := base()
		cfg.ManagedProfiles.ReservedHandles = reserved
		if err := cfg.Validate(); err == nil {
			t.Fatalf("invalid reserved handles accepted: %v", reserved)
		}
	}
	cfg = base()
	cfg.Profiles = []ProfileConfig{{Me: "https://bridge.example/@eric", Backend: "authentik", AllowedSubjects: []string{"sub"}}}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "hosted profile path") {
		t.Fatalf("static profile under /@ should be rejected, got %v", err)
	}
}
