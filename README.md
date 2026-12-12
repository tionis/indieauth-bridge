# IndieAuth Bridge

Experimental self-hostable IndieAuth-to-OIDC bridge for people who want to sign in to IndieAuth-compatible clients with their profile URL while delegating authentication to an OIDC provider.

The first supported backend is [authentik](https://goauthentik.io/) over standard OIDC. The backend boundary is generic so additional OIDC providers or other authentication systems can be added without rewriting the IndieAuth server flow.

## Architecture

```mermaid
sequenceDiagram
  participant User
  participant Client as IndieAuth client
  participant Bridge as indieauth-bridge
  participant OIDC as authentik OIDC

  User->>Client: enter https://eric.example/
  Client->>Client: discover IndieAuth endpoints
  Client->>Bridge: GET /authorize
  Bridge->>Bridge: validate me, client_id, redirect_uri, PKCE
  Bridge->>OIDC: redirect authorization request
  User->>OIDC: authenticate
  OIDC->>Bridge: GET /auth/callback
  Bridge->>OIDC: exchange code and verify ID token
  Bridge->>Bridge: map OIDC identity to configured me URL
  Bridge->>Client: redirect with IndieAuth code
  Client->>Bridge: POST /token
  Bridge->>Client: access token, scope, me, profile
```

## Security Model

The bridge is an authorization server for profile URLs that delegate to it. It
does not manage users. Profiles can publish an OIDC issuer and stable subject in
their HTML, or use an explicit compatibility mapping. A login succeeds only
when the verified OIDC identity matches the binding for the requested `me` URL.

Secure defaults:

- HTTPS is required unless `security.dev_mode` is enabled.
- PKCE S256 is required for IndieAuth authorization requests by default.
- Authorization codes are short-lived, hashed at rest, and one-use.
- Access tokens are stored hashed at rest.
- OIDC state and nonce are generated with `crypto/rand` and validated.
- A sign-in without any scope only authenticates: `/token` then answers with `me` (and nothing else) instead of an access token, as IndieAuth requires.
- Profile data follows the granted scope: the token, profile and introspection responses include the `profile` object only for the `profile` scope, and its email only when `email` is granted too.
- Each sign-in and setup is bound to the browser that started it by an `HttpOnly`, `SameSite=Lax` cookie (`__Host-iab_binding` over HTTPS). A callback or consent link opened in another browser is rejected, so an attacker cannot forward their own half-finished sign-in to someone else. Each backend's `redirect_uri` must therefore be on the same origin as `server.public_url`.
- Redirect URIs must either share origin with `client_id` or be declared by IndieAuth client metadata.
- A consent screen is shown before the bridge redirects back to the IndieAuth client by default.
- Public auth endpoints are protected by a small IP-based rate limiter.
- Security headers and no-store token responses are set.
- Callback URLs and tokens are not logged.

Limitations:

- Dynamic client registration is not implemented.
- SQLite is the only storage backend.
- Rate limiting is in-process. Use sticky routing or a proxy-level limiter if you run multiple bridge replicas.

## Quick Start

Create a config:

```sh
cp examples/config.yaml config.yaml
chmod 600 config.yaml
```

Edit the public bridge URL, authentik settings, and dynamic profile backend.
Set `security.cookie_secret` to at least 32 bytes of random data, for example
the output of `openssl rand -base64 48`. The bridge refuses to start with a
shorter secret or the example value. It derives a separate key from it for each
kind of sealed value (setup sessions, test client state).

Run locally with Podman:

```sh
podman build -t indieauth-bridge:local -f Containerfile .
podman run --rm \
  -p 8080:8080 \
  -v ./config.yaml:/config/config.yaml:ro \
  -v indieauth-bridge-data:/data \
  -e IAB_CONFIG=/config/config.yaml \
  indieauth-bridge:local
```

For local HTTP testing only, set `security.dev_mode: true`, `security.require_https: false`, and use HTTP URLs consistently. In dev mode a missing or weak `cookie_secret` is replaced with a random one for that run. Dev mode no longer turns off TLS certificate checks for the identity provider; if a local authentik uses a self-signed certificate, set `insecure_skip_verify: true` on that backend (the bridge logs a warning).

## Configuration

Minimal shape:

```yaml
server:
  listen: ":8080"
  public_url: "https://indieauth.example.org"
  issuer: "https://indieauth.example.org"

security:
  cookie_secret: "replace-with-at-least-32-random-bytes"
  code_ttl: "5m"
  auth_request_ttl: "10m"
  access_token_ttl: "24h"
  require_https: true
  require_pkce: true
  consent_required: true
  client_metadata_discovery_enabled: true
  # Fetch profiles and client metadata on private/local addresses (homelab).
  allow_private_network_fetches: false
  dev_mode: false

rate_limit:
  enabled: true
  requests_per_minute: 60
  burst: 20
  trusted_proxies: []

dynamic_profiles:
  enabled: true
  backend: "authentik"
  metadata_name: "indieauth-identity"

profiles:
  - me: "https://eric.example/"
    display_name: "Eric"
    email: "eric@example.org"
    backend: "authentik"
    allowed_subjects: ["authentik-user-sub"]

backends:
  authentik:
    type: "authentik"
    issuer: "https://auth.example.org/application/o/indieauth/"
    client_id: "..."
    client_secret: "..."
    redirect_uri: "https://indieauth.example.org/auth/callback"
    scopes: ["openid", "profile", "email"]

storage:
  type: "sqlite"
  path: "/data/bridge.db"
  # Audit events older than this are deleted (Go duration; 2160h = 90 days).
  audit_retention: "2160h"
```

`profiles` is optional when dynamic profiles are enabled. Static profiles take
precedence when a URL is present in both modes.

Environment overrides use the `IAB_` prefix:

- `IAB_CONFIG`
- `IAB_SERVER_LISTEN`
- `IAB_SERVER_PUBLIC_URL`
- `IAB_SERVER_ISSUER`
- `IAB_SECURITY_COOKIE_SECRET`
- `IAB_SECURITY_DEV_MODE`
- `IAB_SECURITY_REQUIRE_HTTPS`
- `IAB_SECURITY_REQUIRE_PKCE`
- `IAB_SECURITY_CONSENT_REQUIRED`
- `IAB_SECURITY_CLIENT_METADATA_DISCOVERY_ENABLED`
- `IAB_RATE_LIMIT_ENABLED`
- `IAB_RATE_LIMIT_REQUESTS_PER_MINUTE`
- `IAB_RATE_LIMIT_BURST`
- `IAB_STORAGE_PATH`
- `IAB_BACKENDS_AUTHENTIK_ISSUER`
- `IAB_BACKENDS_AUTHENTIK_CLIENT_ID`
- `IAB_BACKENDS_AUTHENTIK_CLIENT_SECRET`
- `IAB_BACKENDS_AUTHENTIK_REDIRECT_URI`

## Authentik Setup

In authentik:

1. Create or choose an Application.
2. Add an OAuth2/OpenID Provider.
3. Set client type to `Confidential`.
4. Set redirect URI to `https://indieauth.example.org/auth/callback`.
5. Enable scopes `openid`, `profile`, and `email`.
6. Copy the issuer URL, client ID, and client secret into the bridge config.
7. Keep the provider's subject mode on a stable user identifier, rather than a
   mutable username.

For dynamic profiles, sign in at
`https://indieauth.example.org/setup` and copy the generated metadata tag into
the `<head>` of every profile page that should use the account. The setup page
shows the complete discovery and identity fragments and can validate a
published profile URL against the account used during setup:

```html
<meta name="indieauth-identity" content="https://auth.example.org/application/o/indieauth/ authentik-user-sub">
```

The page is the source of truth. Adding the same tag to multiple profile URLs
links all of them to one OIDC identity; removing it revokes the binding. The
identifier is public and allows those profile URLs to be correlated.

## Managed Profiles

Managed profiles give users who do not have a personal website a stable,
ready-to-use IndieAuth identity on the bridge itself:

```yaml
managed_profiles:
  enabled: true
  backend: authentik
  # Optional: keep handles for specific accounts (handle: OIDC subject).
  reserved_handles:
    eric: "authentik-user-sub"
```

A new hosted profile takes its handle from the user's username, first come,
first served. Anyone who can choose their username at authentik could claim
`/@eric` before Eric signs in. List handles in `reserved_handles` to give them
only to a specific account. Profiles that already exist keep their handles.
Static `profiles` may not use the `/@` path on `public_url` while hosted
profiles are enabled.

After signing in at `/setup`, the bridge creates
`https://indieauth.example.org/@username`. The initial handle comes from the
OIDC `preferred_username`, but ownership is stored against the immutable issuer
and subject. Later username changes therefore do not change the identity URL,
and a handle collision receives a deterministic suffix. Handles are never
dynamically resolved through the identity-provider directory.

Managed pages advertise the bridge endpoints and expose a minimal public
`h-card`, but do not publish the Authentik subject. The same user may continue
to use independently hosted profile pages through `dynamic_profiles`.

Returning to `/setup` lets the owner edit the managed profile's display name,
plain-text bio, optional HTTPS website link, and accent color. Updates require
a short-lived encrypted setup credential bound to the same OIDC issuer and
subject. Handles, identity bindings, arbitrary HTML, custom CSS, and remote
profile images are deliberately not editable. Once customized, presentation
fields are not overwritten by later changes to the user's OIDC claims.

## Embedded Login Tester

`https://indieauth.example.org/test` is an IndieAuth client for end-to-end
testing. Enter a profile URL and it will:

1. Fetch the profile and discover modern `indieauth-metadata` or legacy
   authorization/token endpoint links.
2. Start an authorization-code flow with PKCE using the tester URL as the
   IndieAuth `client_id`.
3. Validate callback state and the authorization issuer when the server
   advertises one.
4. Exchange the code at the token endpoint, or verify it at the authorization
   endpoint for legacy Web Sign-In profiles, then show all returned data.

Test state is authenticated and encrypted in a short-lived, HttpOnly,
SameSite cookie. The callback result is marked `no-store`; access tokens are
displayed once and are not persisted by the bridge. Profile, authorization
metadata, and token endpoint connections use the same public-address and
DNS-rebinding protections as dynamic profile discovery.

By default the tester only runs sign-ins through this bridge: profiles that
delegate to another authorization server are refused. Testing other servers
means the bridge sends a POST to a token endpoint any visitor picks and shows
the response, which makes it usable as an open proxy. Enable it only where
that is acceptable, or turn the tester off:

```yaml
test_client:
  enabled: true           # false removes /test and the links to it
  external_servers: false # true allows testing other authorization servers
```

Static profile selectors remain available for compatibility:

- Use `allowed_subjects` for the strongest stable mapping.
- Add `allowed_usernames` or `allowed_emails` only when users cannot change those claims themselves. In authentik, check that System → Settings does not let users change their username or email. Emails match only when the provider sends `email_verified: true`. Usernames and emails are compared case-insensitively for ASCII letters only. The bridge logs a warning at startup, and `check-config` lists the profiles that use these selectors.
- Use `allowed_groups` when membership is the administrative control point.

To find the stable authentik subject claim, use authentik's provider test flow or any OIDC token inspection tool to inspect an ID token for the Application. The claim named `sub` is the value to put in `profiles[].allowed_subjects`. A typical workflow is:

1. Finish authentik provider setup with redirect URI `https://indieauth.example.org/auth/callback`.
2. Start a login from an IndieAuth client or OIDC test client.
3. Inspect the returned ID token claims.
4. Copy the exact `sub` value into `allowed_subjects`.
5. Keep username/email selectors as optional fallback selectors, not the primary authorization binding.

The authentik issuer usually looks like:

```text
https://auth.example.org/application/o/indieauth/
```

## Profile Website Setup

Add IndieAuth discovery links to the HTML for your profile URL:

```html
<link rel="indieauth-metadata" href="https://indieauth.example.org/.well-known/oauth-authorization-server">
<link rel="authorization_endpoint" href="https://indieauth.example.org/authorize">
<link rel="token_endpoint" href="https://indieauth.example.org/token">
<meta name="indieauth-identity" content="https://auth.example.org/application/o/indieauth/ authentik-user-sub">
```

IndieAuth clients whose callback URL is not the same origin as `client_id` should publish client metadata at their `client_id` URL. The bridge accepts either JSON:

```json
{
  "redirect_uris": ["https://client.example/callback"]
}
```

or an HTML link:

```html
<link rel="redirect_uri" href="https://client.example/callback">
```

Metadata example:

```json
{
  "issuer": "https://indieauth.example.org",
  "authorization_endpoint": "https://indieauth.example.org/authorize",
  "token_endpoint": "https://indieauth.example.org/token",
  "introspection_endpoint": "https://indieauth.example.org/introspect",
  "revocation_endpoint": "https://indieauth.example.org/revoke",
  "response_types_supported": ["code"],
  "grant_types_supported": ["authorization_code"],
  "code_challenge_methods_supported": ["S256"],
  "scopes_supported": ["profile", "email"],
  "token_endpoint_auth_methods_supported": ["none"]
}
```

`/introspect` is open by default: anyone holding an access token can look it
up. To require resource servers to authenticate (RFC 7662), give each a random
secret of at least 32 bytes and have it send `Authorization: Bearer <secret>`:

```yaml
security:
  introspection_bearer_tokens:
    - "output of: openssl rand -base64 48"
```

## Reverse Proxy

Caddy:

```caddyfile
indieauth.example.org {
  header Strict-Transport-Security "max-age=31536000; includeSubDomains"
  request_body {
    max_size 64KB
  }
  reverse_proxy 127.0.0.1:8080
}
```

nginx:

```nginx
server {
  listen 443 ssl http2;
  server_name indieauth.example.org;
  client_max_body_size 64k;
  add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;

  location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_connect_timeout 5s;
    proxy_send_timeout 30s;
    proxy_read_timeout 30s;
  }
}
```

If the bridge is behind trusted reverse proxies and you want rate limiting to use the original client IP from `X-Forwarded-For`, configure `server.trusted_proxies` or `rate_limit.trusted_proxies` with the proxy IPs or CIDR ranges. Do not trust forwarded headers from arbitrary clients. The bridge reads `X-Forwarded-For` from the right, skipping trusted proxies, and uses the first address a trusted proxy reported, so entries a client adds itself are ignored. Without `trusted_proxies`, every request behind a proxy shares the proxy's address and one rate limit bucket; the bridge logs a warning once when it sees forwarded headers from a peer it does not trust.

IPv6 clients are limited per /64 block. The limiter tracks at most 100,000 clients; while that many are active, new clients are refused on the limited endpoints.

## Health Checks

`GET /healthz` returns a successful empty response after the HTTP server is
ready. The distroless image also exposes a config-independent client command so
container runtimes do not need to add a shell or HTTP utility:

```sh
/indieauth-bridge healthcheck --url http://127.0.0.1:8080/healthz
```

The command accepts `--timeout` as a Go duration, exits zero only for a 2xx
response, and rejects non-HTTP URLs.

## Backup and Restore

SQLite state lives under the configured `storage.path`, normally `/data/bridge.db` in containers. Back up the database and its WAL sidecar files together:

```sh
podman stop indieauth-bridge
cp /srv/indieauth-bridge/data/bridge.db* /backup/indieauth-bridge/
podman start indieauth-bridge
```

For hot backups, use SQLite's online backup tooling from the host or a temporary maintenance container instead of copying only `bridge.db` while the service is running. Restore by stopping the service, replacing the database files from the backup, fixing ownership for the container user if needed, and starting the service again.

## Podman Quadlet

Example unit: `docs/indieauth-bridge.container`

```ini
[Container]
Image=ghcr.io/OWNER/indieauth-bridge:latest
ContainerName=indieauth-bridge
PublishPort=127.0.0.1:8080:8080
Volume=/srv/indieauth-bridge/config.yaml:/config/config.yaml:ro
Volume=/srv/indieauth-bridge/data:/data
Environment=IAB_CONFIG=/config/config.yaml

[Service]
Restart=always

[Install]
WantedBy=default.target
```

## GitHub Actions and Images

The test workflow runs:

```sh
test -z "$(gofmt -l $(git ls-files '*.go' ':!:vendor/*'))"
go mod tidy
go mod vendor
go vet -mod=vendor ./...
go test -mod=vendor ./...
go test -mod=vendor -race ./...
```

The container workflow builds with Buildah and pushes to GHCR on `main` and `vX.Y.Z` tags. Published tags include:

- `latest` for `main`
- the git SHA
- `vX.Y.Z` and `X.Y.Z` for semver tags

OCI labels include source, revision, version, and description.

The publishing workflow also generates an SPDX JSON SBOM and publishes GitHub artifact attestations for build provenance and the SBOM.

Dependabot is configured for Go modules with vendoring enabled, plus GitHub Actions updates. Go dependency PRs should include the corresponding `vendor/` changes.

## Development

Run locally:

```sh
go run ./cmd/indieauth-bridge -config examples/config.yaml
```

Validate configuration without starting the HTTP server:

```sh
go run ./cmd/indieauth-bridge check-config -config examples/config.yaml
```

Run checks:

```sh
gofmt -w $(git ls-files '*.go' ':!:vendor/*')
go mod tidy
go mod vendor
go vet -mod=vendor ./...
go test -mod=vendor ./...
go test -mod=vendor -race ./...
```

Dependencies are vendored in `vendor/`. After changing `go.mod`, run `go mod tidy` and `go mod vendor`, then commit the resulting `go.mod`, `go.sum`, and `vendor/` changes together.

Build a container:

```sh
podman build -t indieauth-bridge:local -f Containerfile .
```

## Adding a Backend

Implement `internal/backends.Backend`:

```go
type Backend interface {
    Name() string
    BeginAuth(ctx context.Context, req AuthRequest) (redirectURL string, state BackendState, err error)
    CompleteAuth(ctx context.Context, callback CallbackRequest, state BackendState) (Identity, err error)
}
```

Most OIDC providers should reuse `internal/backends/oidc`. Provider-specific packages should mainly set defaults, normalize claims when necessary, and document provider setup. Non-OIDC backends can return the same stable `Identity` fields and use the same configured profile authorization checks.

## Threat Model

Primary threats and mitigations:

- Open redirect: redirect URIs are absolute, fragment-free, HTTPS by default, and same-origin with `client_id`.
- Cross-origin client redirects: when enabled, client metadata discovery fetches `client_id` and accepts only declared `redirect_uris` or `rel=redirect_uri` links. It refuses metadata URLs that resolve to non-public addresses (see below).
- Requests to user-supplied URLs (profile pages, client metadata, discovered endpoints, the test client's token exchange) never reach loopback, private, link-local, carrier-grade NAT, multicast or reserved addresses, nor NAT64, 6to4 or Teredo addresses that could translate to them. Every address is checked again when the connection opens, so a DNS answer that changes after validation is refused too. This holds even with `require_https: false`; only `dev_mode` or `security.allow_private_network_fetches: true` lifts it.
- Code interception: PKCE S256 is required by default, codes expire quickly, and codes are one-use.
- OIDC replay or mix-up: backend state and nonce are stored server-side and checked on callback; ID tokens are verified for issuer, audience, expiry, signature, and nonce by `go-oidc`.
- Token database disclosure: authorization codes and access tokens are stored as SHA-256 hashes.
- Profile claim confusion: a backend identity must match explicit configured selectors for the requested `me`.
- Dynamic profile impersonation: the bridge fetches the requested profile over
  HTTPS, requires it to delegate IndieAuth back to this bridge, snapshots its
  issuer/subject binding before OIDC login, and compares the returned stable
  subject in constant time.
- Dynamic profile SSRF: profile fetches reject local and private targets, limit
  redirects to the original origin, and cap response time and size.
- Managed profile takeover: public handles are normalized and unique, while
  ownership is keyed by immutable OIDC issuer and subject. Username changes do
  not transfer or rename an established identity URL.
- Tester as an open proxy: the embedded client refuses other authorization servers unless `test_client.external_servers` is enabled, and can be disabled entirely.
- Tester mix-up and request forgery: the embedded client uses cryptographically
  protected short-lived state, PKCE S256, issuer checking when advertised, and
  an HttpOnly SameSite cookie.
- Tester token handling: token responses are never logged or persisted and are
  returned only on a `no-store` result page.
- Unwanted approvals: consent is enabled by default so the user sees the client, redirect URI, profile, and requested scope before code issuance.

Operational responsibilities:

- Put the bridge behind HTTPS.
- Protect `config.yaml` and SQLite data.
- Back up `bridge.db` with its WAL sidecar files, or use SQLite online backup tooling.
- Keep authentik client secrets private.
- Prefer `allowed_subjects` over mutable user claims.

## Troubleshooting

- `invalid redirect_uri`: ensure the IndieAuth client's `redirect_uri` has the same origin as `client_id` or is declared in client metadata.
- `invalid me URL`: profile URLs follow the IndieAuth rules: `https` (or `http` where allowed), a domain name rather than an IP address, no port, no `.` or `..` path segments, no fragment, no user name or password. Dev mode allows ports and IP addresses for local testing. A profile page may redirect only within its own path (for example `/~eric` to `/~eric/`).
- `unknown me URL`: dynamic profiles are disabled and the submitted `me` URL
  does not canonicalize to one of the configured `profiles[].me` values.
- `profile identity metadata could not be verified`: the page is unavailable,
  does not delegate to this bridge, or has missing, ambiguous, or mismatched
  `indieauth-identity` metadata.
- `invalid or expired state`: the OIDC callback is stale, repeated, or did not originate from this bridge.
- `identity is not allowed`: the authentik user authenticated correctly but does not match the requested profile mapping.
- OIDC discovery failures: verify the authentik issuer URL and that the bridge can reach authentik from the container network.
- `this sign-in was started in a different browser or has expired`: the callback arrived without the browser binding cookie set when the sign-in started. Start again in one browser, and check that the backend `redirect_uri` is on the same origin as `server.public_url` and that cookies are not blocked for the bridge.
- Consent page expired: restart the IndieAuth login flow; consent requests share the short authorization-code TTL.
- indieauth.com login compatibility: indieauth.com uses an older Web Sign-In flow without PKCE. Empty-scope sign-in requests are accepted for profile verification, while token exchange still requires PKCE when `security.require_pkce` is true. Set `security.allow_legacy_sign_in: false` to require PKCE for these requests too, if you do not need indieauth.com.
- Client metadata or profile fetch rejected: the host may resolve to a private or local address. This is blocked unless `dev_mode` or `security.allow_private_network_fetches` is enabled, to keep visitors from making the bridge reach internal services (SSRF).
