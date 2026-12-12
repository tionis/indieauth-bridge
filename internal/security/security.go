package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
)

const tokenBytes = 32

func RandomToken() (string, error) {
	b := make([]byte, tokenBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// Purposes for sealed values. Each derives its own key and is bound into
// the ciphertext, so a value sealed for one purpose never opens as another.
const (
	PurposeSetupIdentity = "setup-identity"
	PurposeTestClient    = "test-client"
)

// Seal encrypts and authenticates plaintext with a key derived from secret
// for the given purpose.
func Seal(secret, purpose string, plaintext []byte) (string, error) {
	aead, err := sealingAEAD(secret, purpose)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nonce, nonce, plaintext, []byte(purpose))
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

// Open reverses Seal; it fails for a different secret or purpose.
func Open(secret, purpose, value string) ([]byte, error) {
	sealed, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return nil, errors.New("invalid sealed value")
	}
	aead, err := sealingAEAD(secret, purpose)
	if err != nil {
		return nil, err
	}
	if len(sealed) < aead.NonceSize() {
		return nil, errors.New("invalid sealed value")
	}
	nonce, ciphertext := sealed[:aead.NonceSize()], sealed[aead.NonceSize():]
	plaintext, err := aead.Open(nil, nonce, ciphertext, []byte(purpose))
	if err != nil {
		return nil, errors.New("invalid sealed value")
	}
	return plaintext, nil
}

// sealingAEAD derives a per-purpose AES-256-GCM key as
// HMAC-SHA256(secret, label || purpose).
func sealingAEAD(secret, purpose string) (cipher.AEAD, error) {
	if purpose == "" {
		return nil, errors.New("sealing purpose is required")
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("indieauth-bridge seal v1\x00" + purpose))
	block, err := aes.NewCipher(mac.Sum(nil))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func ConstantTimeEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func VerifyPKCES256(verifier, challenge string) bool {
	if verifier == "" || challenge == "" {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	expected := base64.RawURLEncoding.EncodeToString(sum[:])
	return ConstantTimeEqual(expected, challenge)
}

func ValidateCodeChallenge(challenge, method string) error {
	if challenge == "" {
		return errors.New("code_challenge is required")
	}
	if method != "S256" {
		return errors.New("code_challenge_method must be S256")
	}
	if len(challenge) < 43 || len(challenge) > 128 {
		return errors.New("code_challenge length is invalid")
	}
	for _, r := range challenge {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '.' || r == '_' || r == '~' {
			continue
		}
		return errors.New("code_challenge contains invalid characters")
	}
	return nil
}

func CanonicalURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("url must be absolute")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	u.Fragment = ""
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String(), nil
}

func ValidateHTTPSURL(raw string, allowHTTP bool) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if u.Scheme == "" || u.Host == "" {
		return nil, errors.New("url must be absolute")
	}
	if u.User != nil {
		return nil, errors.New("url must not include userinfo")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !allowHTTP {
			return nil, errors.New("http is only allowed in dev mode")
		}
	default:
		return nil, errors.New("url must use https")
	}
	if host := u.Hostname(); host == "" || strings.ContainsAny(host, " \t\r\n") {
		return nil, errors.New("url host is invalid")
	}
	return u, nil
}

// ValidateProfileURL applies the IndieAuth profile URL rules (section 3.2)
// on top of ValidateHTTPSURL: no fragment, no "." or ".." path segments,
// and, unless allowPortAndIP, no port and no IP address host.
func ValidateProfileURL(raw string, allowHTTP, allowPortAndIP bool) (*url.URL, error) {
	u, err := ValidateHTTPSURL(raw, allowHTTP)
	if err != nil {
		return nil, err
	}
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return nil, errors.New("profile URL must not contain a fragment")
	}
	// Check the decoded path too: a server that decodes %2f before splitting
	// sees "/~eric%2f%2e%2e" as /~eric/..
	for _, path := range []string{u.EscapedPath(), u.Path} {
		for _, segment := range strings.Split(path, "/") {
			switch strings.ToLower(segment) {
			case ".", "..", "%2e", "%2e%2e", ".%2e", "%2e.":
				return nil, errors.New("profile URL must not contain . or .. path segments")
			}
		}
	}
	if !allowPortAndIP {
		if u.Port() != "" {
			return nil, errors.New("profile URL must not contain a port")
		}
		if net.ParseIP(u.Hostname()) != nil || numericHost(u.Hostname()) {
			return nil, errors.New("profile URL host must be a domain name, not an IP address")
		}
	}
	return u, nil
}

// numericHost reports whether host's last label is a number, as in "0",
// "2130706433", "127.1" or "0x7f.1". No top-level domain is numeric, and
// resolvers read such names as IPv4 addresses.
func numericHost(host string) bool {
	host = strings.TrimSuffix(host, ".")
	label := strings.ToLower(host[strings.LastIndex(host, ".")+1:])
	if label == "" {
		return false
	}
	digits := strings.TrimPrefix(label, "0x")
	if digits == "" {
		return true
	}
	base := "0123456789"
	if digits != label {
		base = "0123456789abcdef"
	}
	return strings.Trim(digits, base) == ""
}

func SameOrigin(a, b *url.URL) bool {
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(normalizedHostPort(a), normalizedHostPort(b))
}

func ValidateRedirectURI(clientID, redirectURI string, allowHTTP bool) error {
	client, err := ValidateHTTPSURL(clientID, allowHTTP)
	if err != nil {
		return fmt.Errorf("client_id: %w", err)
	}
	redirect, err := ValidateHTTPSURL(redirectURI, allowHTTP)
	if err != nil {
		return fmt.Errorf("redirect_uri: %w", err)
	}
	if redirect.Fragment != "" {
		return errors.New("redirect_uri must not contain a fragment")
	}
	if !SameOrigin(client, redirect) {
		return errors.New("redirect_uri must have the same origin as client_id")
	}
	return nil
}

func normalizedHostPort(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else if u.Scheme == "http" {
			port = "80"
		}
	}
	return net.JoinHostPort(host, port)
}
