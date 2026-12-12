package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRunHealthcheckAcceptsSuccessfulResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	if got := runHealthcheck([]string{"--url", server.URL}); got != 0 {
		t.Fatalf("runHealthcheck() = %d, want 0", got)
	}
}

func TestRunHealthcheckRejectsFailedResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()

	if got := runHealthcheck([]string{"--url", server.URL}); got != 1 {
		t.Fatalf("runHealthcheck() = %d, want 1", got)
	}
}

func TestRunHealthcheckRejectsNonHTTPURL(t *testing.T) {
	if got := runHealthcheck([]string{"--url", "file:///tmp/health"}); got != 2 {
		t.Fatalf("runHealthcheck() = %d, want 2", got)
	}
}

func TestNewHTTPServerBoundsSlowClients(t *testing.T) {
	server := newHTTPServer(":0", http.NotFoundHandler())
	if server.ReadHeaderTimeout <= 0 || server.ReadTimeout <= 0 || server.WriteTimeout <= 0 || server.IdleTimeout <= 0 {
		t.Fatalf("all server timeouts must be set: %+v", server)
	}
	if server.MaxHeaderBytes <= 0 || server.MaxHeaderBytes > 1<<20 {
		t.Fatalf("unexpected MaxHeaderBytes %d", server.MaxHeaderBytes)
	}
}
