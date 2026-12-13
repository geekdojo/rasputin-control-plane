package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/profile"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// Profile's routes (geekdojo/geekdojo-brain#319): a person reads and
// changes their own account. Each is classed self, takes no account id, and
// reaches only the caller's principal; profile.Reader and profile.Changes
// authorize, and every change is a self account change decided by
// accounts.Requests.

const (
	codeNotYourCredential = "not_your_credential"

	msgProfileUnread     = "Your account can't be read right now. Try again in a moment."
	msgNotYourCredential = "That sign-in method isn't on your account. Reload the page to see your sign-in methods."
	msgProfileNotReady   = "The sign-in service isn't ready, so nothing was changed. Try again."

	msgInvalidDisplayName = "The request body must be a JSON object with one field, displayName: 1 to 255 characters with no control character."
	msgInvalidLabel       = "The request body must be a JSON object with one field, label: 1 to 255 characters with no control character."
	msgInvalidRemove      = "The request body must be empty, or a JSON object with one optional string field, stateToken."
	msgInvalidRequireMFA  = "The request body must be a JSON object with a true or false field, on, and optionally a string field, stateToken."
	msgInvalidEndOthers   = "The request body must be empty, or an empty JSON object."

	// meBodyLimit bounds a body: one name or label of at most 255
	// characters, or a token.
	meBodyLimit = 2 << 10
)

// ProfileReader reads the caller's own account (*profile.Reader).
type ProfileReader interface {
	Account(ctx context.Context, p auth.Principal) (profile.Account, error)
	Credentials(ctx context.Context, p auth.Principal) ([]profile.Credential, error)
}

// ProfileChanges asks for the caller's own changes (*profile.Changes).
type ProfileChanges interface {
	SetDisplayName(ctx context.Context, p auth.Principal, name secret.Value) (accounts.Answer, error)
	RenameCredential(ctx context.Context, p auth.Principal, id string, label secret.Value) (accounts.Answer, error)
	RemoveCredential(ctx context.Context, p auth.Principal, id, token string) (accounts.Answer, error)
	SetRequireMFA(ctx context.Context, p auth.Principal, on bool, token string) (accounts.Answer, error)
	EndOtherSessions(ctx context.Context, p auth.Principal) (accounts.Answer, error)
}

// SetProfile installs Profile's reads and changes, under keycloak only;
// until then the routes answer 503 identity_not_ready.
func (s *Server) SetProfile(r ProfileReader, c ProfileChanges) {
	s.profileReader, s.profileChanges = r, c
}

// decodeMe decodes r's body into v strictly: one JSON object, no unknown
// field, nothing after it, no larger than meBodyLimit. With emptyOK an
// empty body is no fields. It returns a fixed cause, or "".
func decodeMe(w http.ResponseWriter, r *http.Request, v any, emptyOK bool) string {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, meBodyLimit))
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	switch {
	case errors.Is(err, io.EOF) && emptyOK:
		return ""
	case err != nil:
		return bodyCause(err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return "trailing"
	}
	return ""
}

// profileReady answers 503 and reports false while Profile is not wired.
func (s *Server) profileReady(w http.ResponseWriter, r *http.Request) bool {
	if s.profileReader == nil || s.profileChanges == nil {
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codeIdentityNotReady, msgProfileNotReady, slog.String("cause", "unwired"))
		return false
	}
	return true
}

// writeProfileUnread answers a read Profile could not make: 503 with a
// fixed cause, never the upstream text.
func (s *Server) writeProfileUnread(w http.ResponseWriter, r *http.Request, err error) {
	cause := "read"
	var re *profile.ReadError
	if errors.As(err, &re) {
		cause = re.Cause
	}
	s.writeCodedError(w, r, http.StatusServiceUnavailable, codeIdentityNotReady, msgProfileUnread, slog.String("cause", cause))
}

// GET /api/me — the caller's own account.
func (s *Server) handleProfileAccount(w http.ResponseWriter, r *http.Request) {
	if !s.profileReady(w, r) {
		return
	}
	p, _ := auth.PrincipalFrom(r.Context())
	a, err := s.profileReader.Account(r.Context(), p)
	if err != nil {
		s.writeProfileUnread(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, a)
}

// GET /api/me/credentials — the caller's own sign-in methods.
func (s *Server) handleProfileCredentials(w http.ResponseWriter, r *http.Request) {
	if !s.profileReady(w, r) {
		return
	}
	p, _ := auth.PrincipalFrom(r.Context())
	cs, err := s.profileReader.Credentials(r.Context(), p)
	if err != nil {
		s.writeProfileUnread(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, cs)
}

// writeProfileChange answers a Profile change: a credential the caller
// does not hold is 403 not_your_credential with one WARN naming the caller
// and the route, never the id; anything else as an account change.
func (s *Server) writeProfileChange(w http.ResponseWriter, r *http.Request, kind, invalidMsg string, ans accounts.Answer, err error) {
	if errors.Is(err, profile.ErrNotYours) {
		p, _ := auth.PrincipalFrom(r.Context())
		s.writeCodedError(w, r, http.StatusForbidden, codeNotYourCredential, msgNotYourCredential,
			slog.String("event", "profile.credential_refused"), slog.String("sub", p.Sub))
		return
	}
	s.writeAccountAnswer(w, r, kind, invalidMsg, ans, err)
}

// PATCH /api/me {displayName} — set_display_name.
func (s *Server) handleProfileName(w http.ResponseWriter, r *http.Request) {
	if !s.profileReady(w, r) {
		return
	}
	var req struct {
		DisplayName *string `json:"displayName"`
	}
	if cause := decodeMe(w, r, &req, false); cause != "" || req.DisplayName == nil {
		s.writeCodedError(w, r, http.StatusBadRequest, codeInvalidRequest, msgInvalidDisplayName, slog.String("cause", causeOr(cause, "field_missing")))
		return
	}
	p, _ := auth.PrincipalFrom(r.Context())
	ans, err := s.profileChanges.SetDisplayName(r.Context(), p, secret.New([]byte(*req.DisplayName)))
	s.writeProfileChange(w, r, accounts.KindSetDisplayName, msgInvalidDisplayName, ans, err)
}

// PATCH /api/me/credentials/{id} {label} — rename_credential.
func (s *Server) handleProfileRename(w http.ResponseWriter, r *http.Request) {
	if !s.profileReady(w, r) {
		return
	}
	var req struct {
		Label *string `json:"label"`
	}
	if cause := decodeMe(w, r, &req, false); cause != "" || req.Label == nil {
		s.writeCodedError(w, r, http.StatusBadRequest, codeInvalidRequest, msgInvalidLabel, slog.String("cause", causeOr(cause, "field_missing")))
		return
	}
	p, _ := auth.PrincipalFrom(r.Context())
	ans, err := s.profileChanges.RenameCredential(r.Context(), p, r.PathValue("id"), secret.New([]byte(*req.Label)))
	s.writeProfileChange(w, r, accounts.KindRenameCredential, msgInvalidLabel, ans, err)
}

// DELETE /api/me/credentials/{id} {stateToken?} — remove_credential: 409
// confirm_needed, then {next} for the fresh sign-in that removes it.
func (s *Server) handleProfileRemove(w http.ResponseWriter, r *http.Request) {
	if !s.profileReady(w, r) {
		return
	}
	var req struct {
		StateToken string `json:"stateToken"`
	}
	if cause := decodeMe(w, r, &req, true); cause != "" {
		s.writeCodedError(w, r, http.StatusBadRequest, codeInvalidRequest, msgInvalidRemove, slog.String("cause", cause))
		return
	}
	p, _ := auth.PrincipalFrom(r.Context())
	ans, err := s.profileChanges.RemoveCredential(r.Context(), p, r.PathValue("id"), req.StateToken)
	s.writeProfileChange(w, r, accounts.KindRemoveCredential, msgInvalidRemove, ans, err)
}

// PUT /api/me/require-mfa {on, stateToken?} — set_require_mfa: 409
// setup_needed while a requirement is missing, else {next}.
func (s *Server) handleProfileRequireMFA(w http.ResponseWriter, r *http.Request) {
	if !s.profileReady(w, r) {
		return
	}
	var req struct {
		On         *bool  `json:"on"`
		StateToken string `json:"stateToken"`
	}
	if cause := decodeMe(w, r, &req, false); cause != "" || req.On == nil {
		s.writeCodedError(w, r, http.StatusBadRequest, codeInvalidRequest, msgInvalidRequireMFA, slog.String("cause", causeOr(cause, "field_missing")))
		return
	}
	p, _ := auth.PrincipalFrom(r.Context())
	ans, err := s.profileChanges.SetRequireMFA(r.Context(), p, *req.On, req.StateToken)
	s.writeProfileChange(w, r, accounts.KindSetRequireMFA, msgInvalidRequireMFA, ans, err)
}

// POST /api/me/sessions/end-others — sign_out, keeping the caller's own
// session.
func (s *Server) handleProfileEndOthers(w http.ResponseWriter, r *http.Request) {
	if !s.profileReady(w, r) {
		return
	}
	var req struct{}
	if cause := decodeMe(w, r, &req, true); cause != "" {
		s.writeCodedError(w, r, http.StatusBadRequest, codeInvalidRequest, msgInvalidEndOthers, slog.String("cause", cause))
		return
	}
	p, _ := auth.PrincipalFrom(r.Context())
	ans, err := s.profileChanges.EndOtherSessions(r.Context(), p)
	s.writeProfileChange(w, r, accounts.KindSignOut, msgInvalidEndOthers, ans, err)
}

// causeOr is cause, or fallback when it is "".
func causeOr(cause, fallback string) string {
	if cause == "" {
		return fallback
	}
	return cause
}
