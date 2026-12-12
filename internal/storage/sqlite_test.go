package storage

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/eric/indieauth-bridge/internal/backends"
)

func TestAuthorizationCodeOneUseAndExpiry(t *testing.T) {
	ctx := context.Background()
	store, err := OpenSQLite(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now()
	code := "code"
	err = store.CreateAuthorizationCode(ctx, code, AuthorizationCode{
		Me:                  "https://eric.example/",
		ClientID:            "https://client.example/",
		RedirectURI:         "https://client.example/callback",
		CodeChallenge:       "challenge",
		CodeChallengeMethod: "S256",
		ExpiresAt:           now.Add(time.Minute),
		CreatedAt:           now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ConsumeAuthorizationCode(ctx, code, now); err != nil {
		t.Fatalf("first consume failed: %v", err)
	}
	if _, err := store.ConsumeAuthorizationCode(ctx, code, now); err != ErrUsed {
		t.Fatalf("expected used error, got %v", err)
	}
	expired := "expired"
	if err := store.CreateAuthorizationCode(ctx, expired, AuthorizationCode{ExpiresAt: now.Add(-time.Second), CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ConsumeAuthorizationCode(ctx, expired, now); err != ErrExpired {
		t.Fatalf("expected expired error, got %v", err)
	}
}

func TestAuthRequestByBackendState(t *testing.T) {
	ctx := context.Background()
	store, err := OpenSQLite(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now()
	err = store.CreateAuthRequest(ctx, AuthRequest{
		ID:           "req",
		Backend:      "authentik",
		BackendState: backends.BackendState{State: "oidc-state", Nonce: "nonce"},
		Me:           "https://eric.example/",
		ClientID:     "https://client.example/",
		RedirectURI:  "https://client.example/callback",
		ExpiresAt:    now.Add(time.Minute),
		CreatedAt:    now,
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := store.GetAuthRequestByBackendState(ctx, "authentik", "oidc-state")
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != "req" || got.BackendState.Nonce != "nonce" {
		t.Fatalf("unexpected request: %+v", got)
	}
}

func TestAccessTokenLookupAndRevoke(t *testing.T) {
	ctx := context.Background()
	store, err := OpenSQLite(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now()
	token := "access-token"
	if err := store.CreateAccessToken(ctx, token, AccessToken{
		Me:        "https://eric.example/",
		ClientID:  "https://client.example/",
		Scope:     "profile",
		ExpiresAt: now.Add(time.Hour),
		CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	got, err := store.GetAccessToken(ctx, token, now)
	if err != nil {
		t.Fatal(err)
	}
	if got.Me != "https://eric.example/" || got.TokenHash == token {
		t.Fatalf("unexpected token record: %+v", got)
	}
	if err := store.RevokeAccessToken(ctx, token, now); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetAccessToken(ctx, token, now); err != ErrRevoked {
		t.Fatalf("expected revoked token, got %v", err)
	}
}

func TestConsentRequestExpiry(t *testing.T) {
	ctx := context.Background()
	store, err := OpenSQLite(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now()
	if err := store.CreateConsentRequest(ctx, ConsentRequest{
		ID:          "consent",
		CSRFToken:   "csrf",
		Me:          "https://eric.example/",
		ClientID:    "https://client.example/",
		RedirectURI: "https://client.example/callback",
		Subject:     "sub",
		ExpiresAt:   now.Add(time.Minute),
		CreatedAt:   now,
	}); err != nil {
		t.Fatal(err)
	}
	got, err := store.GetConsentRequest(ctx, "consent", now)
	if err != nil {
		t.Fatal(err)
	}
	if got.CSRFToken != "csrf" {
		t.Fatalf("unexpected consent request: %+v", got)
	}
	if _, err := store.GetConsentRequest(ctx, "consent", now.Add(2*time.Minute)); err != ErrExpired {
		t.Fatalf("expected expired consent request, got %v", err)
	}
}

func TestSchemaMigrationsRecorded(t *testing.T) {
	ctx := context.Background()
	store, err := OpenSQLite(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	var count int
	if err := store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count < 4 {
		t.Fatalf("expected migrations to be recorded, got %d", count)
	}
}

func TestManagedProfileLifecycleAndUniqueness(t *testing.T) {
	ctx := context.Background()
	store, err := OpenSQLite(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now()
	profile := ManagedProfile{
		Handle: "eric", Issuer: "https://auth.example/", Subject: "sub",
		DisplayName: "Eric", CreatedAt: now, UpdatedAt: now,
	}
	if err := store.CreateManagedProfile(ctx, profile); err != nil {
		t.Fatal(err)
	}
	got, err := store.GetManagedProfileByHandle(ctx, "ERIC")
	if err != nil || got.Subject != "sub" {
		t.Fatalf("case-insensitive lookup failed: profile=%+v err=%v", got, err)
	}
	if err := store.CreateManagedProfile(ctx, ManagedProfile{
		Handle: "other", Issuer: profile.Issuer, Subject: profile.Subject,
		CreatedAt: now, UpdatedAt: now,
	}); err != ErrConflict {
		t.Fatalf("expected identity conflict, got %v", err)
	}
	profile.DisplayName = "Eric W."
	profile.Bio = "Builds small internet things."
	profile.WebsiteURL = "https://example.test/"
	profile.Accent = "violet"
	profile.Customized = true
	profile.UpdatedAt = now.Add(time.Minute)
	if err := store.UpdateManagedProfile(ctx, profile); err != nil {
		t.Fatal(err)
	}
	got, err = store.GetManagedProfileByIdentity(ctx, profile.Issuer, profile.Subject)
	if err != nil || got.Handle != "eric" || got.DisplayName != "Eric W." ||
		got.Bio != profile.Bio || got.WebsiteURL != profile.WebsiteURL ||
		got.Accent != "violet" || !got.Customized {
		t.Fatalf("identity lookup/update failed: profile=%+v err=%v", got, err)
	}
}

func TestCleanupPrunesOldAuditEvents(t *testing.T) {
	ctx := context.Background()
	store, err := OpenSQLite(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now()
	for _, age := range []time.Duration{100 * 24 * time.Hour, 91 * 24 * time.Hour, time.Hour} {
		if err := store.CreateAuditEvent(ctx, AuditEvent{EventType: "test", CreatedAt: now.Add(-age)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Cleanup(ctx, now, 90*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("expected only the recent audit event to remain, got %d", count)
	}
}

func TestAuthorizationCodeReplayRevokesIssuedTokens(t *testing.T) {
	ctx := context.Background()
	store, err := OpenSQLite(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now()
	if err := store.CreateAuthorizationCode(ctx, "code", AuthorizationCode{ExpiresAt: now.Add(time.Minute), CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	rec, err := store.ConsumeAuthorizationCode(ctx, "code", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateAccessToken(ctx, "token", AccessToken{CodeHash: rec.CodeHash, ExpiresAt: now.Add(time.Hour), CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateAccessToken(ctx, "unrelated", AccessToken{CodeHash: "other", ExpiresAt: now.Add(time.Hour), CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	// Cleanup between the two uses must not forget that the code was used.
	if err := store.Cleanup(ctx, now, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ConsumeAuthorizationCode(ctx, "code", now); err != ErrUsed {
		t.Fatalf("expected used error, got %v", err)
	}
	if _, err := store.GetAccessToken(ctx, "token", now); err != ErrRevoked {
		t.Fatalf("token from a replayed code should be revoked, got %v", err)
	}
	if _, err := store.GetAccessToken(ctx, "unrelated", now); err != nil {
		t.Fatalf("unrelated token should stay valid: %v", err)
	}
}

func TestRequestsCanBeClaimedOnlyOnce(t *testing.T) {
	ctx := context.Background()
	store, err := OpenSQLite(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now()
	if err := store.CreateConsentRequest(ctx, ConsentRequest{ID: "c", CSRFToken: "x", ExpiresAt: now.Add(time.Minute), CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateAuthRequest(ctx, AuthRequest{ID: "a", Backend: "b", BackendState: backends.BackendState{State: "s"}, ExpiresAt: now.Add(time.Minute), CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteConsentRequest(ctx, "c"); err != nil {
		t.Fatalf("first consent claim: %v", err)
	}
	if err := store.DeleteConsentRequest(ctx, "c"); !errors.Is(err, ErrUsed) {
		t.Fatalf("second consent claim = %v, want ErrUsed", err)
	}
	if err := store.DeleteAuthRequest(ctx, "a"); err != nil {
		t.Fatalf("first auth request claim: %v", err)
	}
	if err := store.DeleteAuthRequest(ctx, "a"); !errors.Is(err, ErrUsed) {
		t.Fatalf("second auth request claim = %v, want ErrUsed", err)
	}
}
