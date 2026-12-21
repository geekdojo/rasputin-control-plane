package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/signingkey"
)

// SigningKeyRotation decides the signing key's compromise rotation
// (*signingkey.Keeper): nil when tok is the current token, else the
// confirmation to answer. A read that fails is an error.
type SigningKeyRotation interface {
	Confirm(ctx context.Context, tok string) (*signingkey.Confirmation, error)
}

// SetSigningKeyRotation installs the rotation's confirmation, under
// keycloak only; until then the route answers 503 identity_not_ready.
func (s *Server) SetSigningKeyRotation(k SigningKeyRotation) { s.signingKey = k }

const (
	msgSigningKeyNotReady = "The sign-in service isn't ready, so the signing key wasn't rotated. Try again."
	msgInvalidRotation    = `The request must be {"stateToken": "..."} and nothing else.`
)

// POST /api/identity/signing-key/rotate
// Body: {"stateToken": "..."}. Without the current token it answers 409
// confirm_needed {error, stateToken}, the error naming what a rotation
// breaks; with it, 202 {"job": "<id>"} for identity.rotate_signing_key,
// whose step checks the token again against the realm as it is then
// (geekdojo/geekdojo-brain#1033).
func (s *Server) handleRotateSigningKey(w http.ResponseWriter, r *http.Request) {
	if s.signingKey == nil {
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codeIdentityNotReady, msgSigningKeyNotReady, slog.String("cause", "unwired"))
		return
	}
	var req signingkey.RotateSpec
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, operatorSecretBodyLimit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		s.writeCodedError(w, r, http.StatusBadRequest, codeInvalidRequest, msgInvalidRotation, slog.String("cause", bodyCause(err)))
		return
	}
	conf, err := s.signingKey.Confirm(r.Context(), req.StateToken)
	switch {
	case err != nil:
		// The identity client logged the call; its detail stays there.
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codeIdentityNotReady, msgSigningKeyNotReady, slog.String("cause", "identity"))
		return
	case conf != nil:
		s.writeConfirmNeeded(w, accounts.Confirmation{Sentence: conf.Sentence, Token: conf.Token})
		return
	}
	j, err := s.runner.SubmitFor(r.Context(), submitter(r), signingkey.RotateKind, req, nil)
	if err != nil {
		s.writeSubmitError(w, r, signingkey.RotateKind, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"job": j.ID})
}
