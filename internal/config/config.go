package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/eric/indieauth-bridge/internal/security"
	"gopkg.in/yaml.v3"
)

type Duration struct {
	time.Duration
}

func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var s string
	if err := value.Decode(&s); err != nil {
		return err
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	d.Duration = parsed
	return nil
}

func (d Duration) MarshalYAML() (any, error) {
	return d.String(), nil
}

type Config struct {
	Server          ServerConfig             `yaml:"server"`
	Security        SecurityConfig           `yaml:"security"`
	RateLimit       RateLimitConfig          `yaml:"rate_limit"`
	DynamicProfiles DynamicProfilesConfig    `yaml:"dynamic_profiles"`
	ManagedProfiles ManagedProfilesConfig    `yaml:"managed_profiles"`
	TestClient      TestClientConfig         `yaml:"test_client"`
	Profiles        []ProfileConfig          `yaml:"profiles"`
	Backends        map[string]BackendConfig `yaml:"backends"`
	Storage         StorageConfig            `yaml:"storage"`
}

type ServerConfig struct {
	Listen         string   `yaml:"listen"`
	PublicURL      string   `yaml:"public_url"`
	Issuer         string   `yaml:"issuer"`
	TrustedProxies []string `yaml:"trusted_proxies"`
}

type SecurityConfig struct {
	CookieSecret string `yaml:"cookie_secret"`
	// CookieSecretGenerated is set when dev mode replaced a missing or weak
	// cookie_secret with a random one for this run.
	CookieSecretGenerated          bool     `yaml:"-"`
	CodeTTL                        Duration `yaml:"code_ttl"`
	AuthRequestTTL                 Duration `yaml:"auth_request_ttl"`
	AccessTokenTTL                 Duration `yaml:"access_token_ttl"`
	RequireHTTPS                   bool     `yaml:"require_https"`
	RequirePKCE                    bool     `yaml:"require_pkce"`
	ConsentRequired                bool     `yaml:"consent_required"`
	ClientMetadataDiscoveryEnabled bool     `yaml:"client_metadata_discovery_enabled"`
	// AllowPrivateNetworkFetches lets the bridge fetch profiles, client
	// metadata and endpoints on private or local addresses. Off by default;
	// dev_mode implies it.
	AllowPrivateNetworkFetches bool `yaml:"allow_private_network_fetches"`
	// AllowLegacySignIn accepts old Web Sign-In requests without PKCE (as
	// sent by indieauth.com) even when RequirePKCE is set. Such codes can
	// only be redeemed for the profile URL, never for a token.
	AllowLegacySignIn bool `yaml:"allow_legacy_sign_in"`
	// IntrospectionBearerTokens, when set, are the secrets resource servers
	// must send as "Authorization: Bearer ..." to call /introspect
	// (RFC 7662 section 2.1). Empty leaves /introspect open.
	IntrospectionBearerTokens []string `yaml:"introspection_bearer_tokens"`
	DevMode                   bool     `yaml:"dev_mode"`
}

type RateLimitConfig struct {
	Enabled           bool     `yaml:"enabled"`
	RequestsPerMinute int      `yaml:"requests_per_minute"`
	Burst             int      `yaml:"burst"`
	TrustedProxies    []string `yaml:"trusted_proxies"`
}

type DynamicProfilesConfig struct {
	Enabled      bool   `yaml:"enabled"`
	Backend      string `yaml:"backend"`
	MetadataName string `yaml:"metadata_name"`
}

// TestClientConfig controls the embedded IndieAuth test client at /test.
type TestClientConfig struct {
	Enabled bool `yaml:"enabled"`
	// ExternalServers lets the test client run sign-ins against other
	// authorization servers. The bridge then fetches and POSTs to URLs any
	// visitor chooses and shows the responses, so it is off by default.
	ExternalServers bool `yaml:"external_servers"`
}

type ManagedProfilesConfig struct {
	Enabled bool   `yaml:"enabled"`
	Backend string `yaml:"backend"`
	// ReservedHandles maps a hosted-profile handle to the OIDC subject that
	// may claim it. That subject gets the handle when its profile is first
	// created; nobody else can, whatever their username.
	ReservedHandles map[string]string `yaml:"reserved_handles"`
}

type ProfileConfig struct {
	Me               string   `yaml:"me"`
	DisplayName      string   `yaml:"display_name"`
	Email            string   `yaml:"email"`
	Backend          string   `yaml:"backend"`
	AllowedSubjects  []string `yaml:"allowed_subjects"`
	AllowedUsernames []string `yaml:"allowed_usernames"`
	AllowedEmails    []string `yaml:"allowed_emails"`
	AllowedGroups    []string `yaml:"allowed_groups"`
}

type BackendConfig struct {
	Type               string   `yaml:"type"`
	Issuer             string   `yaml:"issuer"`
	ClientID           string   `yaml:"client_id"`
	ClientSecret       string   `yaml:"client_secret"`
	RedirectURI        string   `yaml:"redirect_uri"`
	Scopes             []string `yaml:"scopes"`
	InsecureSkipVerify bool     `yaml:"insecure_skip_verify"`
}

type StorageConfig struct {
	Type string `yaml:"type"`
	Path string `yaml:"path"`
	// AuditRetention is how long audit events are kept before cleanup
	// deletes them.
	AuditRetention Duration `yaml:"audit_retention"`
}

func Default() Config {
	return Config{
		Server: ServerConfig{
			Listen: ":8080",
		},
		Security: SecurityConfig{
			CodeTTL:                        Duration{Duration: 5 * time.Minute},
			AuthRequestTTL:                 Duration{Duration: 10 * time.Minute},
			AccessTokenTTL:                 Duration{Duration: 24 * time.Hour},
			RequireHTTPS:                   true,
			RequirePKCE:                    true,
			ConsentRequired:                true,
			ClientMetadataDiscoveryEnabled: true,
			AllowLegacySignIn:              true,
		},
		RateLimit: RateLimitConfig{
			Enabled:           true,
			RequestsPerMinute: 60,
			Burst:             20,
		},
		DynamicProfiles: DynamicProfilesConfig{
			MetadataName: "indieauth-identity",
		},
		ManagedProfiles: ManagedProfilesConfig{
			Backend: "authentik",
		},
		TestClient: TestClientConfig{
			Enabled: true,
		},
		Backends: map[string]BackendConfig{},
		Storage: StorageConfig{
			Type:           "sqlite",
			Path:           "/data/bridge.db",
			AuditRetention: Duration{Duration: 90 * 24 * time.Hour},
		},
	}
}

func Load(path string) (Config, error) {
	cfg := Default()
	if path == "" {
		path = os.Getenv("IAB_CONFIG")
	}
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return Config{}, err
		}
		if err := yaml.Unmarshal(b, &cfg); err != nil {
			return Config{}, err
		}
	}
	applyEnv(&cfg)
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func applyEnv(cfg *Config) {
	set := func(key string, dst *string) {
		if v := os.Getenv(key); v != "" {
			*dst = v
		}
	}
	set("IAB_SERVER_LISTEN", &cfg.Server.Listen)
	set("IAB_SERVER_PUBLIC_URL", &cfg.Server.PublicURL)
	set("IAB_SERVER_ISSUER", &cfg.Server.Issuer)
	set("IAB_SECURITY_COOKIE_SECRET", &cfg.Security.CookieSecret)
	set("IAB_STORAGE_PATH", &cfg.Storage.Path)
	if v := os.Getenv("IAB_SECURITY_DEV_MODE"); v != "" {
		cfg.Security.DevMode = parseBool(v)
	}
	if v := os.Getenv("IAB_SECURITY_REQUIRE_HTTPS"); v != "" {
		cfg.Security.RequireHTTPS = parseBool(v)
	}
	if v := os.Getenv("IAB_SECURITY_REQUIRE_PKCE"); v != "" {
		cfg.Security.RequirePKCE = parseBool(v)
	}
	if v := os.Getenv("IAB_SECURITY_CONSENT_REQUIRED"); v != "" {
		cfg.Security.ConsentRequired = parseBool(v)
	}
	if v := os.Getenv("IAB_SECURITY_CLIENT_METADATA_DISCOVERY_ENABLED"); v != "" {
		cfg.Security.ClientMetadataDiscoveryEnabled = parseBool(v)
	}
	if v := os.Getenv("IAB_RATE_LIMIT_ENABLED"); v != "" {
		cfg.RateLimit.Enabled = parseBool(v)
	}
	if v := os.Getenv("IAB_RATE_LIMIT_REQUESTS_PER_MINUTE"); v != "" {
		if parsed, err := parsePositiveInt(v); err == nil {
			cfg.RateLimit.RequestsPerMinute = parsed
		}
	}
	if v := os.Getenv("IAB_RATE_LIMIT_BURST"); v != "" {
		if parsed, err := parsePositiveInt(v); err == nil {
			cfg.RateLimit.Burst = parsed
		}
	}
	if cfg.Backends == nil {
		cfg.Backends = map[string]BackendConfig{}
	}
	b := cfg.Backends["authentik"]
	set("IAB_BACKENDS_AUTHENTIK_ISSUER", &b.Issuer)
	set("IAB_BACKENDS_AUTHENTIK_CLIENT_ID", &b.ClientID)
	set("IAB_BACKENDS_AUTHENTIK_CLIENT_SECRET", &b.ClientSecret)
	set("IAB_BACKENDS_AUTHENTIK_REDIRECT_URI", &b.RedirectURI)
	if b.Type == "" && (b.Issuer != "" || b.ClientID != "" || b.ClientSecret != "") {
		b.Type = "authentik"
	}
	if b.Type != "" || b.Issuer != "" || b.ClientID != "" || b.ClientSecret != "" || b.RedirectURI != "" {
		cfg.Backends["authentik"] = b
	}
}

func parsePositiveInt(v string) (int, error) {
	var out int
	if _, err := fmt.Sscanf(strings.TrimSpace(v), "%d", &out); err != nil {
		return 0, err
	}
	if out <= 0 {
		return 0, errors.New("value must be positive")
	}
	return out, nil
}

func parseBool(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "y", "on":
		return true
	default:
		return false
	}
}

func (cfg *Config) Validate() error {
	if cfg.Server.Listen == "" {
		return errors.New("server.listen is required")
	}
	if cfg.Server.PublicURL == "" {
		return errors.New("server.public_url is required")
	}
	publicURL, err := security.CanonicalURL(cfg.Server.PublicURL)
	if err != nil {
		return fmt.Errorf("server.public_url: %w", err)
	}
	cfg.Server.PublicURL = strings.TrimRight(publicURL, "/")
	if cfg.Server.Issuer == "" {
		cfg.Server.Issuer = cfg.Server.PublicURL
	}
	issuer, err := security.CanonicalURL(cfg.Server.Issuer)
	if err != nil {
		return fmt.Errorf("server.issuer: %w", err)
	}
	cfg.Server.Issuer = strings.TrimRight(issuer, "/")
	if weakCookieSecret(cfg.Security.CookieSecret) {
		if !cfg.Security.DevMode {
			return fmt.Errorf("security.cookie_secret must be at least %d bytes of random data and not an example value; generate one with: openssl rand -base64 48", minCookieSecretBytes)
		}
		// A known or empty secret would let anyone forge setup sessions, so
		// even dev mode uses a random secret for this run instead.
		secret, err := security.RandomToken()
		if err != nil {
			return err
		}
		cfg.Security.CookieSecret = secret
		cfg.Security.CookieSecretGenerated = true
	}
	for i, token := range cfg.Security.IntrospectionBearerTokens {
		if len(token) < minCookieSecretBytes {
			return fmt.Errorf("security.introspection_bearer_tokens[%d] must be at least %d bytes", i, minCookieSecretBytes)
		}
	}
	if cfg.Security.CodeTTL.Duration <= 0 || cfg.Security.AuthRequestTTL.Duration <= 0 || cfg.Security.AccessTokenTTL.Duration <= 0 {
		return errors.New("security TTL values must be positive")
	}
	if cfg.RateLimit.RequestsPerMinute <= 0 {
		cfg.RateLimit.RequestsPerMinute = 60
	}
	if cfg.RateLimit.Burst <= 0 {
		cfg.RateLimit.Burst = 20
	}
	if len(cfg.Profiles) == 0 && !cfg.DynamicProfiles.Enabled && !cfg.ManagedProfiles.Enabled {
		return errors.New("at least one profile, dynamic_profiles.enabled, or managed_profiles.enabled is required")
	}
	seenProfiles := map[string]bool{}
	for i := range cfg.Profiles {
		p := &cfg.Profiles[i]
		meURL, err := security.ValidateProfileURL(p.Me, cfg.Security.DevMode || !cfg.Security.RequireHTTPS, cfg.Security.DevMode || sameOriginAs(p.Me, cfg.Server.PublicURL))
		if err != nil {
			return fmt.Errorf("profiles[%d].me: %w", i, err)
		}
		me, err := security.CanonicalURL(meURL.String())
		if err != nil {
			return fmt.Errorf("profiles[%d].me: %w", i, err)
		}
		p.Me = me
		if seenProfiles[p.Me] {
			return fmt.Errorf("duplicate profile me %q", p.Me)
		}
		seenProfiles[p.Me] = true
		if p.Backend == "" {
			return fmt.Errorf("profiles[%d].backend is required", i)
		}
		if len(p.AllowedSubjects) == 0 && len(p.AllowedUsernames) == 0 && len(p.AllowedEmails) == 0 && len(p.AllowedGroups) == 0 {
			return fmt.Errorf("profiles[%d] must define at least one allowed identity selector", i)
		}
	}
	if len(cfg.Backends) == 0 {
		return errors.New("at least one backend is required")
	}
	for name, b := range cfg.Backends {
		if b.Type == "" {
			return fmt.Errorf("backends.%s.type is required", name)
		}
		if b.Issuer == "" || b.ClientID == "" || b.ClientSecret == "" || b.RedirectURI == "" {
			return fmt.Errorf("backends.%s issuer, client_id, client_secret, and redirect_uri are required", name)
		}
		if _, err := security.ValidateHTTPSURL(b.Issuer, cfg.Security.DevMode || !cfg.Security.RequireHTTPS); err != nil {
			return fmt.Errorf("backends.%s.issuer: %w", name, err)
		}
		redirectURL, err := security.ValidateHTTPSURL(b.RedirectURI, cfg.Security.DevMode || !cfg.Security.RequireHTTPS)
		if err != nil {
			return fmt.Errorf("backends.%s.redirect_uri: %w", name, err)
		}
		// The browser binding cookie is set on public_url and must reach the
		// callback, so the callback has to live on the same origin.
		if publicOrigin, err := url.Parse(cfg.Server.PublicURL); err != nil || !security.SameOrigin(publicOrigin, redirectURL) {
			return fmt.Errorf("backends.%s.redirect_uri must be on the same origin as server.public_url", name)
		}
		if len(b.Scopes) == 0 {
			b.Scopes = []string{"openid", "profile", "email"}
			cfg.Backends[name] = b
		}
	}
	if cfg.DynamicProfiles.Enabled {
		if cfg.DynamicProfiles.Backend == "" {
			return errors.New("dynamic_profiles.backend is required when dynamic profiles are enabled")
		}
		if _, ok := cfg.Backends[cfg.DynamicProfiles.Backend]; !ok {
			return fmt.Errorf("dynamic_profiles.backend %q is not configured", cfg.DynamicProfiles.Backend)
		}
		if strings.TrimSpace(cfg.DynamicProfiles.MetadataName) == "" {
			return errors.New("dynamic_profiles.metadata_name is required when dynamic profiles are enabled")
		}
		if strings.ContainsAny(cfg.DynamicProfiles.MetadataName, " \t\r\n\"'<>") {
			return errors.New("dynamic_profiles.metadata_name contains invalid characters")
		}
	}
	if cfg.ManagedProfiles.Enabled {
		if cfg.ManagedProfiles.Backend == "" {
			return errors.New("managed_profiles.backend is required when managed profiles are enabled")
		}
		if _, ok := cfg.Backends[cfg.ManagedProfiles.Backend]; !ok {
			return fmt.Errorf("managed_profiles.backend %q is not configured", cfg.ManagedProfiles.Backend)
		}
		if cfg.DynamicProfiles.Enabled && cfg.ManagedProfiles.Backend != cfg.DynamicProfiles.Backend {
			return errors.New("managed_profiles.backend must match dynamic_profiles.backend when both are enabled")
		}
		for handle, subject := range cfg.ManagedProfiles.ReservedHandles {
			if !validManagedHandle(handle) {
				return fmt.Errorf("managed_profiles.reserved_handles: %q must be 1-32 lowercase letters, digits, '.', '_' or '-', not starting or ending with a separator", handle)
			}
			if strings.TrimSpace(subject) == "" {
				return fmt.Errorf("managed_profiles.reserved_handles.%s needs the OIDC subject that owns it", handle)
			}
		}
		publicURL, _ := url.Parse(cfg.Server.PublicURL)
		for i, p := range cfg.Profiles {
			if u, err := url.Parse(p.Me); err == nil && publicURL != nil && security.SameOrigin(u, publicURL) && strings.HasPrefix(u.Path, "/@") {
				return fmt.Errorf("profiles[%d].me %q is under the hosted profile path /@ on public_url; move it or disable managed_profiles", i, p.Me)
			}
		}
	}
	if cfg.Storage.Type == "" {
		cfg.Storage.Type = "sqlite"
	}
	if cfg.Storage.Type != "sqlite" {
		return fmt.Errorf("unsupported storage.type %q", cfg.Storage.Type)
	}
	if cfg.Storage.Path == "" {
		return errors.New("storage.path is required")
	}
	if cfg.Storage.AuditRetention.Duration <= 0 {
		return errors.New("storage.audit_retention must be positive")
	}
	return nil
}

// ProfilesWithEditableSelectors lists the static profiles that accept
// allowed_usernames or allowed_emails. Those claims can often be changed by
// the user at the identity provider, so they are weaker than subjects.
func (cfg Config) ProfilesWithEditableSelectors() []string {
	var out []string
	for _, p := range cfg.Profiles {
		if len(p.AllowedUsernames) > 0 || len(p.AllowedEmails) > 0 {
			out = append(out, p.Me)
		}
	}
	return out
}

func sameOriginAs(a, b string) bool {
	au, aerr := url.Parse(a)
	bu, berr := url.Parse(b)
	return aerr == nil && berr == nil && security.SameOrigin(au, bu)
}

func validManagedHandle(handle string) bool {
	if handle == "" || len(handle) > 32 || strings.ContainsAny(handle[:1]+handle[len(handle)-1:], "._-") {
		return false
	}
	for _, r := range handle {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

// minCookieSecretBytes is the shortest accepted cookie_secret: 32 bytes,
// the AES-256 key size the sealing keys are derived to.
const minCookieSecretBytes = 32

// placeholderCookieSecrets are values from documentation and examples.
var placeholderCookieSecrets = map[string]bool{
	"change-me":                             true,
	"replace-with-at-least-32-random-bytes": true,
}

func weakCookieSecret(secret string) bool {
	return len(secret) < minCookieSecretBytes || placeholderCookieSecrets[secret]
}

func (cfg Config) ProfileByMe(me string) (ProfileConfig, bool) {
	canonical, err := security.CanonicalURL(me)
	if err != nil {
		return ProfileConfig{}, false
	}
	for _, p := range cfg.Profiles {
		if p.Me == canonical {
			return p, true
		}
	}
	return ProfileConfig{}, false
}
