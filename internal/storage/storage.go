package storage

import (
	"context"
	"errors"
	"time"

	"github.com/eric/indieauth-bridge/internal/backends"
)

var (
	ErrNotFound = errors.New("not found")
	ErrUsed     = errors.New("already used")
	ErrExpired  = errors.New("expired")
	ErrRevoked  = errors.New("revoked")
	ErrConflict = errors.New("conflict")
)

type AuthRequest struct {
	ID                  string
	Backend             string
	BackendState        backends.BackendState
	Me                  string
	ClientID            string
	RedirectURI         string
	Scope               string
	ClientState         string
	CodeChallenge       string
	CodeChallengeMethod string
	ProfileJSON         []byte
	// BrowserBinding is the hash of the browser binding cookie set when the
	// request started; the callback must present the same cookie.
	BrowserBinding string
	ExpiresAt      time.Time
	CreatedAt      time.Time
}

type AuthorizationCode struct {
	CodeHash            string
	Me                  string
	ClientID            string
	RedirectURI         string
	Scope               string
	CodeChallenge       string
	CodeChallengeMethod string
	ProfileJSON         []byte
	ExpiresAt           time.Time
	CreatedAt           time.Time
}

type AccessToken struct {
	TokenHash string
	// CodeHash names the authorization code the token was issued for, so a
	// replay of that code can revoke it.
	CodeHash    string
	Me          string
	ClientID    string
	Scope       string
	ProfileJSON []byte
	ExpiresAt   time.Time
	CreatedAt   time.Time
	RevokedAt   *time.Time
}

type ConsentRequest struct {
	ID                  string
	CSRFToken           string
	Me                  string
	ClientID            string
	RedirectURI         string
	Scope               string
	ClientState         string
	CodeChallenge       string
	CodeChallengeMethod string
	ProfileJSON         []byte
	Subject             string
	// BrowserBinding is copied from the auth request so only the browser that
	// signed in can view or answer the consent prompt.
	BrowserBinding string
	ExpiresAt      time.Time
	CreatedAt      time.Time
}

type AuditEvent struct {
	EventType string
	Subject   string
	Me        string
	ClientID  string
	CreatedAt time.Time
}

type ManagedProfile struct {
	Handle      string
	Issuer      string
	Subject     string
	DisplayName string
	Bio         string
	WebsiteURL  string
	Accent      string
	Customized  bool
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

type Store interface {
	Close() error
	CreateAuthRequest(context.Context, AuthRequest) error
	GetAuthRequestByBackendState(context.Context, string, string) (AuthRequest, error)
	// DeleteAuthRequest and DeleteConsentRequest return ErrUsed when the
	// request was already deleted: only one caller can claim it.
	DeleteAuthRequest(context.Context, string) error
	CreateAuthorizationCode(context.Context, string, AuthorizationCode) error
	ConsumeAuthorizationCode(context.Context, string, time.Time) (AuthorizationCode, error)
	CreateAccessToken(context.Context, string, AccessToken) error
	GetAccessToken(context.Context, string, time.Time) (AccessToken, error)
	RevokeAccessToken(context.Context, string, time.Time) error
	CreateConsentRequest(context.Context, ConsentRequest) error
	GetConsentRequest(context.Context, string, time.Time) (ConsentRequest, error)
	DeleteConsentRequest(context.Context, string) error
	CreateAuditEvent(context.Context, AuditEvent) error
	CreateManagedProfile(context.Context, ManagedProfile) error
	GetManagedProfileByHandle(context.Context, string) (ManagedProfile, error)
	GetManagedProfileByIdentity(context.Context, string, string) (ManagedProfile, error)
	UpdateManagedProfile(context.Context, ManagedProfile) error
	// Cleanup deletes expired requests, codes and tokens, and audit events
	// older than auditRetention.
	Cleanup(ctx context.Context, now time.Time, auditRetention time.Duration) error
}
