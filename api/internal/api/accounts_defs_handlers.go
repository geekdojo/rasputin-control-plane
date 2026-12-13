package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
)

// The Accounts definitions' reads (geekdojo/geekdojo-brain#1021, Identity
// 6.3; ui.md §2.3-2.4): GET /api/accounts/roles (the ROLES matrix), GET
// /api/accounts/policy (SIGN-IN POLICY) and GET /api/accounts/claims
// (CLAIMS and each person's values). Each is AccountsRead, control under
// iam, and each answers 503 identity_not_ready until it is wired, under
// keycloak only.

// ClaimsReading reads the claims (*accounts.ClaimsReader).
type ClaimsReading interface {
	Read(ctx context.Context) (accounts.Claims, error)
}

// AccountsDefsDeps are the definitions' reads: the claims, and the sign-in
// policy as the composition root built it.
type AccountsDefsDeps struct {
	Claims ClaimsReading
	Policy accounts.SignInPolicy
}

// SetAccountsDefinitions installs the definitions' reads. A nil Claims
// installs nothing.
func (s *Server) SetAccountsDefinitions(d AccountsDefsDeps) {
	if d.Claims == nil {
		return
	}
	s.accountsDefs = &d
}

// unwiredDefs answers 503 identity_not_ready until the reads are wired, and
// reports whether it did.
func (s *Server) unwiredDefs(w http.ResponseWriter, r *http.Request) bool {
	if s.accountsDefs != nil {
		return false
	}
	s.writeCodedError(w, r, http.StatusServiceUnavailable, codeIdentityNotReady, msgAccountsReadNotReady, slog.String("cause", "unwired"))
	return true
}

// GET /api/accounts/roles — accounts.RoleTable, derived from the
// authorization rules; it never fails.
func (s *Server) handleAccountsRoles(w http.ResponseWriter, r *http.Request) {
	if s.unwiredDefs(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, accounts.RoleMatrix())
}

// GET /api/accounts/policy — accounts.SignInPolicy.
func (s *Server) handleAccountsPolicy(w http.ResponseWriter, r *http.Request) {
	if s.unwiredDefs(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, s.accountsDefs.Policy)
}

// GET /api/accounts/claims — accounts.Claims. A failed read answers 503
// accounts_unavailable with its fixed cause, never part of the answer.
func (s *Server) handleAccountsClaims(w http.ResponseWriter, r *http.Request) {
	if s.unwiredDefs(w, r) {
		return
	}
	c, err := s.accountsDefs.Claims.Read(r.Context())
	if err != nil {
		cause := "claims"
		var re *accounts.ReadError
		if errors.As(err, &re) {
			cause = re.Cause
		}
		// The identity error can name an account in its path, so only the
		// fixed cause is logged.
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codeAccountsUnavailable, msgAccountsUnavailable, slog.String("cause", cause))
		return
	}
	writeJSON(w, http.StatusOK, c)
}
