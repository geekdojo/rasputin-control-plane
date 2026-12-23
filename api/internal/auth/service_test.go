package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// ============================================================================
// User WebAuthn methods
// ============================================================================

func TestUser_WebAuthnAccessors(t *testing.T) {
	u := &User{ID: []byte("xyz"), Name: "alice", DisplayName: "Alice"}
	if string(u.WebAuthnID()) != "xyz" {
		t.Error("WebAuthnID mismatch")
	}
	if u.WebAuthnName() != "alice" {
		t.Error("WebAuthnName mismatch")
	}
	if u.WebAuthnDisplayName() != "Alice" {
		t.Error("WebAuthnDisplayName mismatch")
	}
	if got := u.WebAuthnCredentials(); got != nil {
		t.Errorf("WebAuthnCredentials default: want nil, got %v", got)
	}
}

// ============================================================================
// publicUser / bytesToHex
// ============================================================================

// ============================================================================
// randomToken
// ============================================================================

// ============================================================================
// Pending store
// ============================================================================

// ============================================================================
// RequireSession / RequireSessionFunc
// ============================================================================

func TestRequireSession_MissingCookieReturns401(t *testing.T) {
	f := newAuthFixture(t)
	handler := f.svc.RequireSession(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	}))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusUnauthorized {
		t.Errorf("want 401, got %d", w.Code)
	}
}

func TestRequireSessionFunc_DelegatesToRequireSession(t *testing.T) {
	f := newAuthFixture(t)
	called := false
	wrapped := f.svc.RequireSessionFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})
	// No cookie → 401, downstream not called.
	w := httptest.NewRecorder()
	wrapped(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusUnauthorized {
		t.Errorf("want 401, got %d", w.Code)
	}
	if called {
		t.Error("wrapped handler should not have been invoked")
	}
}

// ============================================================================
// Handler bad-input cases (don't need full WebAuthn)
// ============================================================================

// ============================================================================
// The authenticator choice on the wire (geekdojo/geekdojo-brain#586)
// ============================================================================

// ============================================================================
// NewService default-config behavior
// ============================================================================

func TestNewService_DefaultsAreApplied(t *testing.T) {
	f := newAuthFixture(t)
	// Re-create with empty config.
	svc, err := NewService(f.store, Config{}, nopRecorder{})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	if svc.cfg.RPDisplayName == "" {
		t.Error("RPDisplayName default not applied")
	}
	if svc.cfg.RPID == "" {
		t.Error("RPID default not applied")
	}
	if len(svc.cfg.RPOrigins) == 0 {
		t.Error("RPOrigins default not applied")
	}
}

// ============================================================================
// Start / Stop lifecycle (basic — no jitter)
// ============================================================================

func TestStart_Stop_NoPanic(t *testing.T) {
	f := newAuthFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.svc.Start(ctx)
	f.svc.Stop()
}
