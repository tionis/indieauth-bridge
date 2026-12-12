package security

import (
	"crypto/sha256"
	"encoding/base64"
	"testing"
)

func TestRandomTokenUnique(t *testing.T) {
	a, err := RandomToken()
	if err != nil {
		t.Fatal(err)
	}
	b, err := RandomToken()
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("tokens should be unique")
	}
	if len(a) < 32 || len(b) < 32 {
		t.Fatal("token format too short")
	}
}

func TestPKCES256(t *testing.T) {
	verifier := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	if !VerifyPKCES256(verifier, challenge) {
		t.Fatal("expected valid verifier")
	}
	if VerifyPKCES256(verifier+"x", challenge) {
		t.Fatal("expected invalid verifier")
	}
}

func TestSealRoundTripAndTamperRejection(t *testing.T) {
	sealed, err := Seal("test-secret", PurposeTestClient, []byte("short-lived state"))
	if err != nil {
		t.Fatal(err)
	}
	opened, err := Open("test-secret", PurposeTestClient, sealed)
	if err != nil {
		t.Fatal(err)
	}
	if string(opened) != "short-lived state" {
		t.Fatalf("unexpected plaintext: %q", opened)
	}
	tampered := sealed[:len(sealed)-1] + "A"
	if _, err := Open("test-secret", PurposeTestClient, tampered); err == nil {
		t.Fatal("tampered sealed value should be rejected")
	}
	if _, err := Open("other-secret", PurposeTestClient, sealed); err == nil {
		t.Fatal("wrong secret should be rejected")
	}
	if _, err := Open("test-secret", PurposeSetupIdentity, sealed); err == nil {
		t.Fatal("value sealed for one purpose should not open for another")
	}
	if _, err := Seal("test-secret", "", nil); err == nil {
		t.Fatal("empty purpose should be refused")
	}
}

func TestValidateRedirectURI(t *testing.T) {
	if err := ValidateRedirectURI("https://client.example/app", "https://client.example/callback", false); err != nil {
		t.Fatalf("same origin rejected: %v", err)
	}
	if err := ValidateRedirectURI("https://client.example/app", "https://evil.example/callback", false); err == nil {
		t.Fatal("cross-origin redirect accepted")
	}
	if err := ValidateRedirectURI("http://localhost:8080/app", "http://localhost:8080/callback", false); err == nil {
		t.Fatal("http accepted outside dev mode")
	}
	if err := ValidateRedirectURI("http://localhost:8080/app", "http://localhost:8080/callback", true); err != nil {
		t.Fatalf("http rejected in dev mode: %v", err)
	}
}

func TestValidateProfileURL(t *testing.T) {
	for _, raw := range []string{"https://eric.example/", "https://eric.example/~eric/", "https://eric.example/?u=1", "https://eric.example./", "https://1password.example/", "https://example.cafe/", "https://a.b0/"} {
		if _, err := ValidateProfileURL(raw, false, false); err != nil {
			t.Errorf("%s rejected: %v", raw, err)
		}
	}
	for _, raw := range []string{
		"https://eric.example/#me",
		"https://eric.example/~bob/../~eric/",
		"https://eric.example/./",
		"https://eric.example/~bob/%2E%2E/~eric/",
		"https://eric.example:8443/",
		"https://192.0.2.1/",
		"https://[2001:db8::1]/",
		"https://user@eric.example/",
		"https://0/",
		"https://2130706433/",
		"https://127.1/",
		"https://0x7f.1/",
		"https://eric.example/~eric%2f%2e%2e%2f~mallory",
		"https://eric.example/%2f%2e",
	} {
		if _, err := ValidateProfileURL(raw, false, false); err == nil {
			t.Errorf("%s accepted", raw)
		}
	}
	if _, err := ValidateProfileURL("https://127.0.0.1:8080/", false, true); err != nil {
		t.Errorf("port and IP should be allowed when requested: %v", err)
	}
}
