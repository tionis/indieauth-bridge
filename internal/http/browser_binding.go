package bridgehttp

import (
	"net/http"
	"net/url"

	"github.com/eric/indieauth-bridge/internal/security"
)

// A browser binding ties a sign-in to the browser that started it. /authorize
// and /setup set a random cookie and store its hash with the auth request; the
// OIDC callback and the consent prompt accept only a browser that presents the
// same cookie. Without it, an attacker could stop their own sign-in at the
// callback URL and send that link to a victim, whose browser would then show
// the attacker's identity (login CSRF).
const (
	browserBindingCookie       = "iab_binding"
	secureBrowserBindingCookie = "__Host-iab_binding"
)

func (s *Server) browserBindingCookieName() string {
	if s.publicURLIsHTTPS() {
		return secureBrowserBindingCookie
	}
	return browserBindingCookie
}

func (s *Server) publicURLIsHTTPS() bool {
	publicURL, err := url.Parse(s.cfg.Server.PublicURL)
	return err == nil && publicURL.Scheme == "https"
}

// ensureBrowserBinding reuses the browser's binding cookie, or creates one,
// refreshes its lifetime, and returns the hash to store with the request.
// Reusing the value lets one browser run several sign-ins in parallel tabs.
func (s *Server) ensureBrowserBinding(w http.ResponseWriter, r *http.Request) (string, error) {
	value := s.browserBindingValue(r)
	if value == "" {
		var err error
		value, err = security.RandomToken()
		if err != nil {
			return "", err
		}
	}
	lifetime := s.cfg.Security.AuthRequestTTL.Duration + s.cfg.Security.CodeTTL.Duration
	http.SetCookie(w, &http.Cookie{
		Name:     s.browserBindingCookieName(),
		Value:    value,
		Path:     "/",
		MaxAge:   int(lifetime.Seconds()),
		HttpOnly: true,
		Secure:   s.publicURLIsHTTPS(),
		// Lax so the cookie accompanies the top-level redirect back from the
		// identity provider.
		SameSite: http.SameSiteLaxMode,
	})
	return security.HashToken(value), nil
}

// browserBindingMatches reports whether the request carries the binding
// cookie whose hash was stored when the sign-in started.
func (s *Server) browserBindingMatches(r *http.Request, stored string) bool {
	value := s.browserBindingValue(r)
	if value == "" || stored == "" {
		return false
	}
	return security.ConstantTimeEqual(security.HashToken(value), stored)
}

func (s *Server) browserBindingValue(r *http.Request) string {
	cookie, err := r.Cookie(s.browserBindingCookieName())
	if err != nil || !validBindingValue(cookie.Value) {
		return ""
	}
	return cookie.Value
}

// validBindingValue accepts only values shaped like security.RandomToken
// output, so a planted short or odd cookie is replaced rather than reused.
func validBindingValue(value string) bool {
	if len(value) != 43 {
		return false
	}
	for _, r := range value {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			continue
		}
		return false
	}
	return true
}
