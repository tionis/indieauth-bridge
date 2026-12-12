package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"syscall"
	"time"

	"github.com/eric/indieauth-bridge/internal/backends"
	"github.com/eric/indieauth-bridge/internal/backends/authentik"
	oidcbackend "github.com/eric/indieauth-bridge/internal/backends/oidc"
	"github.com/eric/indieauth-bridge/internal/config"
	bridgehttp "github.com/eric/indieauth-bridge/internal/http"
	"github.com/eric/indieauth-bridge/internal/storage"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	if len(os.Args) > 1 && os.Args[1] == "check-config" {
		os.Exit(runCheckConfig(os.Args[2:], logger))
	}
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(runHealthcheck(os.Args[2:]))
	}

	configPath := flag.String("config", "", "path to config file")
	checkConfig := flag.Bool("check-config", false, "validate configuration and exit")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cfg, err := config.Load(*configPath)
	if err != nil {
		logger.Error("configuration failed", "err", err)
		os.Exit(1)
	}
	if cfg.Security.DevMode {
		logger.Warn("dev mode is enabled; HTTP URLs and private network fetches are accepted")
	}
	if cfg.Security.CookieSecretGenerated {
		logger.Warn("dev mode: security.cookie_secret is missing or weak, so a random one is used for this run; setup and test sessions end when the bridge restarts")
	}
	for name, b := range cfg.Backends {
		if b.InsecureSkipVerify {
			logger.Warn("TLS certificate verification is disabled for this backend; an attacker on the network can impersonate the identity provider", "backend", name)
		}
	}
	if profiles := cfg.ProfilesWithEditableSelectors(); len(profiles) > 0 {
		logger.Warn("profiles accept allowed_usernames or allowed_emails; prefer allowed_subjects unless users cannot change these claims at the identity provider", "profiles", profiles)
	}
	if *checkConfig {
		writeConfigSummary(cfg)
		return
	}

	store, err := storage.OpenSQLite(ctx, cfg.Storage.Path)
	if err != nil {
		logger.Error("storage open failed", "err", err)
		os.Exit(1)
	}
	defer store.Close()
	if err := store.Cleanup(ctx, time.Now(), cfg.Storage.AuditRetention.Duration); err != nil {
		logger.Warn("startup cleanup failed", "err", err)
	}

	backendMap, err := buildBackends(ctx, cfg)
	if err != nil {
		logger.Error("backend initialization failed", "err", err)
		os.Exit(1)
	}
	app := bridgehttp.NewServer(cfg, store, backendMap, logger)
	server := newHTTPServer(cfg.Server.Listen, app.Routes())

	go periodicCleanup(ctx, logger, store, cfg.Storage.AuditRetention.Duration)
	go func() {
		logger.Info("listening", "addr", cfg.Server.Listen, "issuer", cfg.Server.Issuer)
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("http server failed", "err", err)
			stop()
		}
	}()

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		logger.Error("graceful shutdown failed", "err", err)
		os.Exit(1)
	}
}

// newHTTPServer bounds how long a client may hold a connection, so slow or
// idle clients cannot pin goroutines. WriteTimeout leaves room for
// /authorize, which may fetch a profile page and client metadata (5 seconds
// each) and discover the OIDC provider before it responds.
func newHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
}

func runHealthcheck(args []string) int {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	target := fs.String("url", "http://127.0.0.1:8080/healthz", "health endpoint URL")
	timeout := fs.Duration("timeout", 5*time.Second, "request timeout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	parsed, err := url.ParseRequestURI(*target)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		fmt.Fprintln(os.Stderr, "healthcheck requires an absolute HTTP or HTTPS URL")
		return 2
	}
	client := &http.Client{Timeout: *timeout}
	resp, err := client.Get(parsed.String())
	if err != nil {
		fmt.Fprintf(os.Stderr, "healthcheck request failed: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		fmt.Fprintf(os.Stderr, "healthcheck returned HTTP %d\n", resp.StatusCode)
		return 1
	}
	return 0
}

func runCheckConfig(args []string, logger *slog.Logger) int {
	fs := flag.NewFlagSet("check-config", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	configPath := fs.String("config", "", "path to config file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		logger.Error("configuration failed", "err", err)
		return 1
	}
	writeConfigSummary(cfg)
	return 0
}

func writeConfigSummary(cfg config.Config) {
	backendNames := make([]string, 0, len(cfg.Backends))
	for name := range cfg.Backends {
		backendNames = append(backendNames, name)
	}
	sort.Strings(backendNames)
	summary := map[string]any{
		"ok":                                  true,
		"listen":                              cfg.Server.Listen,
		"issuer":                              cfg.Server.Issuer,
		"public_url":                          cfg.Server.PublicURL,
		"profile_count":                       len(cfg.Profiles),
		"dynamic_profiles_enabled":            cfg.DynamicProfiles.Enabled,
		"dynamic_profiles_backend":            cfg.DynamicProfiles.Backend,
		"backends":                            backendNames,
		"storage_type":                        cfg.Storage.Type,
		"require_https":                       cfg.Security.RequireHTTPS,
		"require_pkce":                        cfg.Security.RequirePKCE,
		"consent_required":                    cfg.Security.ConsentRequired,
		"client_metadata_discovery":           cfg.Security.ClientMetadataDiscoveryEnabled,
		"rate_limit_enabled":                  cfg.RateLimit.Enabled,
		"rate_limit_requests_per_minute":      cfg.RateLimit.RequestsPerMinute,
		"rate_limit_burst":                    cfg.RateLimit.Burst,
		"warning_dev_mode":                    cfg.Security.DevMode,
		"warning_generated_cookie_secret":     cfg.Security.CookieSecretGenerated,
		"warning_editable_identity_selectors": cfg.ProfilesWithEditableSelectors(),
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	_ = encoder.Encode(summary)
}

func buildBackends(ctx context.Context, cfg config.Config) (map[string]backends.Backend, error) {
	out := map[string]backends.Backend{}
	for name, b := range cfg.Backends {
		backendCfg := oidcbackend.Config{
			Name:               name,
			Issuer:             b.Issuer,
			ClientID:           b.ClientID,
			ClientSecret:       b.ClientSecret,
			RedirectURI:        b.RedirectURI,
			Scopes:             b.Scopes,
			InsecureSkipVerify: b.InsecureSkipVerify,
		}
		switch b.Type {
		case "authentik":
			backend, err := authentik.New(ctx, backendCfg)
			if err != nil {
				return nil, err
			}
			out[name] = backend
		case "oidc":
			backend, err := oidcbackend.New(ctx, backendCfg)
			if err != nil {
				return nil, err
			}
			out[name] = backend
		default:
			return nil, errors.New("unsupported backend type: " + b.Type)
		}
	}
	return out, nil
}

func periodicCleanup(ctx context.Context, logger *slog.Logger, store storage.Store, auditRetention time.Duration) {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			if err := store.Cleanup(ctx, now, auditRetention); err != nil {
				logger.Warn("periodic cleanup failed", "err", err)
			}
		}
	}
}
