package api

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
)

// A signed-in person adds a passkey, a security key, an authenticator app or
// recovery codes to their own account (geekdojo/geekdojo-brain#1150,
// Identity 4.16): POST /api/me/sign-in-methods answers where the browser
// goes for the fresh sign-in that runs it. The person is the caller's
// principal alone; the body names no account.

const (
	codeUnknownMethod = "unknown_method"
	codeClockNotSet   = "clock_not_set"
	codeNotSecondStep = "not_a_second_step"

	msgInvalidMethodBody = "The request body must be a JSON object with a string field, method, and optionally a true or false field, requireMFA."
	msgUnknownMethod     = "Choose a password, a passkey, a security key, an authenticator app or recovery codes."
	msgNotSecondStep     = "Only a passkey, a security key, an authenticator app or recovery codes can set up a second step."
	msgClockNotSet       = "Authenticator apps can be added once Rasputin's clock is set. Add a passkey or security key now, or try again later."
	msgMethodNotReady    = "The sign-in service isn't ready, so nothing was started. Try again."

	// methodBodyLimit bounds the body: one short string field.
	methodBodyLimit = 1 << 10
)

// POST /api/me/sign-in-methods
// Body: {"method": "password"|"passkey"|"security_key"|"authenticator_app"|"recovery_codes", "requireMFA": bool?}.
// The password changes the person's password (geekdojo/geekdojo-brain#319),
// and never sets up a second step: with requireMFA it answers 400.
// Answers 200 {"next": "/api/auth/signin?action=…"}. With requireMFA, the
// setup also turns on "require a second step" at its successful end
// (geekdojo/geekdojo-brain#1167); recovery codes asked for by an account
// holding no second step answer 409 setup_needed.
func (s *Server) handleAddSignInMethod(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Method     *string `json:"method"`
		RequireMFA *bool   `json:"requireMFA"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, methodBodyLimit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || req.Method == nil {
		// The decoder's own text can quote the body, so only a fixed cause
		// is logged.
		s.writeCodedError(w, r, http.StatusBadRequest, codeInvalidRequest, msgInvalidMethodBody, slog.String("cause", "body"))
		return
	}
	m, err := auth.ParseMethod(*req.Method)
	if err != nil {
		s.writeCodedError(w, r, http.StatusBadRequest, codeUnknownMethod, msgUnknownMethod, slog.String("cause", "unknown_method"))
		return
	}
	requireMFA := req.RequireMFA != nil && *req.RequireMFA
	next, err := s.auth.PrepareMethod(w, r, m, requireMFA)
	setup, needs := auth.IsSetupNeeded(err)
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, map[string]string{"next": next})
	case needs:
		s.writeSetupNeeded(w, r, setup.Setup)
	case errors.Is(err, auth.ErrNotSecondStep):
		s.writeCodedError(w, r, http.StatusBadRequest, codeNotSecondStep, msgNotSecondStep, slog.String("cause", "password_require_mfa"))
	case errors.Is(err, auth.ErrClockNotSet):
		s.writeCodedError(w, r, http.StatusConflict, codeClockNotSet, msgClockNotSet, slog.String("cause", "authenticator_app"))
	default:
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codeIdentityNotReady, msgMethodNotReady, slog.String("cause", "no_signin"))
	}
}
