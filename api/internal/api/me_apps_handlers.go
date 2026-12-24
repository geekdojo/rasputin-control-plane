package api

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
)

// Profile's and Your account's APPS block (geekdojo/geekdojo-brain#1029,
// Identity 7.5): the apps the caller signs in to with their Rasputin account,
// each with its declared sign-out, as sentences the page shows verbatim.

const (
	codeAppsUnread = "apps_unread"
	msgAppsUnread  = "Your apps could not be read. Try again."
)

// SignInAppsReader is the caller's sign-in apps (*apps.SignInApps).
type SignInAppsReader interface {
	For(ctx context.Context, sub string) ([]apps.SignInApp, error)
	// All is every app with sign-in on, for the APPS page's catalog
	// (geekdojo/geekdojo-brain#1032).
	All(ctx context.Context) ([]apps.SignInApp, error)
}

// SetSignInApps installs the read GET /api/me/apps answers from; until then
// the route answers 503.
func (s *Server) SetSignInApps(a SignInAppsReader) { s.signInApps = a }

// GET /api/me/apps — the caller's own sign-in apps: [] for a person
// without app access, 503 with a coded error when they cannot be read.
func (s *Server) handleMyApps(w http.ResponseWriter, r *http.Request) {
	if s.signInApps == nil {
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codeAppsUnread, msgAppsUnread, slog.String("cause", "unwired"))
		return
	}
	p, _ := auth.PrincipalFrom(r.Context())
	list, err := s.signInApps.For(r.Context(), p.Sub)
	if err != nil {
		// The error can carry the identity read of the caller's account,
		// which names that account in its path, so only the fixed cause is
		// logged.
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codeAppsUnread, msgAppsUnread, slog.String("cause", "read"))
		return
	}
	writeJSON(w, http.StatusOK, list)
}
