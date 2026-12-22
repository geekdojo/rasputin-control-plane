package api

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
)

// The app drawer's sign-in switch (geekdojo/geekdojo-brain#1027, Identity
// 7.3 part B): GET /api/apps/{id}/sso reads an app's sign-in, and POST
// switches it through the app.sso job.

// appSSOIssuer is the app door's issuer a manual app's owner pastes into it
// (*apps.PlatformValues).
type appSSOIssuer interface {
	Issuer() string
}

// SetAppSSOIssuer installs the issuer GET /api/apps/{id}/sso shows; until
// then it shows none.
func (s *Server) SetAppSSOIssuer(i appSSOIssuer) { s.appSSOIssuer = i }

const (
	codeAppNoSSO      = "app_no_sso"
	codeAppReadFailed = "app_read_failed"

	msgAppNoSSO       = "This app doesn't sign people in with a Rasputin account."
	msgInvalidSSO     = `The request must be {"on": true or false} with an optional string field, stateToken, and nothing else.`
	msgAppReadFailed  = "The app could not be read. The api log names the cause."
	maxAppSSOBodySize = 4 << 10
)

// appSSORequest is POST /api/apps/{id}/sso's body.
type appSSORequest struct {
	On         *bool  `json:"on"`
	StateToken string `json:"stateToken"`
}

// ssoApp reads the app the route names, answering 404 for an unknown app
// or one whose tile does not sign people in; nil means it answered.
func (s *Server) ssoApp(w http.ResponseWriter, r *http.Request) *apps.App {
	app, err := s.apps.Get(r.Context(), r.PathValue("id"))
	switch {
	case err != nil:
		s.writeCodedError(w, r, http.StatusInternalServerError, codeAppReadFailed, msgAppReadFailed, slog.String("err", err.Error()))
		return nil
	case app == nil:
		s.writeCodedError(w, r, http.StatusNotFound, codeAppNotFound, msgAppNotFound)
		return nil
	case app.SSO == nil:
		s.writeCodedError(w, r, http.StatusNotFound, codeAppNoSSO, msgAppNoSSO)
		return nil
	}
	return app
}

// GET /api/apps/{id}/sso
// Answers {on, delivery, client, issuer, clientId}: never a secret.
func (s *Server) handleGetAppSSO(w http.ResponseWriter, r *http.Request) {
	app := s.ssoApp(w, r)
	if app == nil {
		return
	}
	issuer := ""
	if s.appSSOIssuer != nil {
		issuer = s.appSSOIssuer.Issuer()
	}
	state, _ := apps.SSOStateOf(app, issuer)
	writeJSON(w, http.StatusOK, state)
}

// POST /api/apps/{id}/sso
// Body: {"on": bool, "stateToken"?: string}. Turning sign-in on without the
// app's current token answers 409 confirm_needed {error, stateToken};
// otherwise 202 {"job": "<id>"} for app.sso, whose switch step checks the
// token again against the app as it is then.
func (s *Server) handlePostAppSSO(w http.ResponseWriter, r *http.Request) {
	var req appSSORequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAppSSOBodySize))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || req.On == nil {
		cause := "on_missing"
		if err != nil {
			cause = bodyCause(err)
			if errors.Is(err, io.EOF) {
				cause = "body_empty"
			}
		}
		s.writeCodedError(w, r, http.StatusBadRequest, codeInvalidRequest, msgInvalidSSO, slog.String("cause", cause))
		return
	}
	app := s.ssoApp(w, r)
	if app == nil {
		return
	}
	if apps.SSOSwitchNeedsConfirm(app, *req.On, req.StateToken) {
		s.writeConfirmNeeded(w, accounts.Confirmation{Sentence: apps.SSOSwitchConfirmSentence, Token: apps.SSOSwitchToken(app)})
		return
	}
	spec := apps.SSOSwitchSpec{AppID: app.ID, On: req.On, StateToken: req.StateToken}
	j, err := s.runner.SubmitFor(r.Context(), submitter(r), apps.SSOSwitchKind, spec, nil)
	if err != nil {
		s.writeSubmitError(w, r, apps.SSOSwitchKind, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"job": j.ID})
}
