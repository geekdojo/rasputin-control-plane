package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// Every account change (geekdojo/geekdojo-brain#994, Identity 4.12):
// POST /api/accounts/jobs takes {kind, spec, value?}. The service decides
// the request (accounts.Requests): it answers a fresh sign-in's start for
// a change that needs one, and submits nothing then; otherwise it submits
// the job, its value held beside it.

const (
	codeUnknownAccountChange = "unknown_kind"

	msgUnknownAccountChange = "That isn't an account change Rasputin knows."
	msgInvalidAccountChange = "The request must be a JSON object with a kind, a spec the kind takes and, for a kind that takes one, a valid value, and be no larger than 8 KiB."
	msgAccountsNotReady     = "The sign-in service isn't ready, so the change wasn't started. Try again."

	// The start sweep's answers (geekdojo/geekdojo-brain#1287): while it runs
	// with identity ready, and after a run failed (F-1287-09), which waits on
	// the sweep's own retry, not on the person.
	codeAccountsUpdating     = "accounts_updating"
	msgAccountsUpdating      = "Rasputin is updating accounts. Try again in a moment."
	codeAccountsUpdateFailed = "accounts_update_failed"
	msgAccountsUpdateFailed  = "Rasputin couldn't finish updating accounts, so the change wasn't started. It keeps trying on its own, and account changes are paused until it succeeds."
)

// AccountRequester decides an account change request, alone or in a batch
// (*accounts.Requests).
type AccountRequester interface {
	Request(ctx context.Context, by authz.Submitter, sid string, in accounts.RequestInput) (accounts.Answer, error)
	RequestAll(ctx context.Context, by authz.Submitter, sid string, ins []accounts.RequestInput, token string) (accounts.Answer, error)
}

// SetAccountRequests installs the account changes, under keycloak only;
// until then POST /api/accounts/jobs answers 503 identity_not_ready.
func (s *Server) SetAccountRequests(rq AccountRequester) { s.accountRequests = rq }

// codeSetupNeeded: turning on "require a second step" needs a setup first
// (geekdojo/geekdojo-brain#1167 P2).
const codeSetupNeeded = "setup_needed"

// setupLaunch is where the setup a setup_needed answer names starts: the
// add-a-method launcher, posted with requireMFA.
const setupLaunch = "/api/me/sign-in-methods"

// setupNeededBody is setup_needed's 409 body: the coded error, and what is
// missing, the methods that meet it and where to start one (F-1167-28).
type setupNeededBody struct {
	codedError
	Needs      string   `json:"needs"`
	Methods    []string `json:"methods"`
	Launch     string   `json:"launch"`
	RequireMFA bool     `json:"requireMFA"`
}

// writeSetupNeeded answers 409 setup_needed for setup, and writes one INFO
// record under its correlation id: a person was pointed to a setup, which is
// normal flow, not a refusal. It names what is missing, never a credential.
func (s *Server) writeSetupNeeded(w http.ResponseWriter, r *http.Request, setup auth.Setup) {
	id := s.newCorrelationID()
	s.log.LogAttrs(r.Context(), slog.LevelInfo, "Turning on require a second step needs a setup first.",
		slog.String("event", "accounts.require_mfa.setup_needed"), slog.String("needs", setup.Needs),
		slog.String("correlation_id", id), slog.String("route", r.Pattern))
	writeJSON(w, http.StatusConflict, setupNeededBody{
		codedError: codedError{Error: setup.Sentence(), Code: codeSetupNeeded, CorrelationID: id},
		Needs:      setup.Needs, Methods: setup.Methods, Launch: setupLaunch, RequireMFA: true,
	})
}

// codeConfirmNeeded: a change that needs an acknowledgement was sent
// without its current token (geekdojo/geekdojo-brain#1020).
const codeConfirmNeeded = "confirm_needed"

// confirmNeededBody is confirm_needed's 409 body: the consequence sentence
// as the error, and the token the confirmed request carries back.
type confirmNeededBody struct {
	codedError
	StateToken string `json:"stateToken"`
}

// writeConfirmNeeded answers 409 confirm_needed. It is the normal flow, so
// it writes no refusal record (the repair precedent, writeRepairConfirm).
func (s *Server) writeConfirmNeeded(w http.ResponseWriter, c accounts.Confirmation) {
	writeJSON(w, http.StatusConflict, confirmNeededBody{
		codedError: codedError{Error: c.Sentence, Code: codeConfirmNeeded, CorrelationID: s.newCorrelationID()},
		StateToken: c.Token,
	})
}

// accountChange is one change in a batch's body.
type accountChange struct {
	Kind string          `json:"kind"`
	Spec json.RawMessage `json:"spec"`
}

// POST /api/accounts/jobs
// Body: {"kind": "accounts.<kind>", "spec": {...}, "value": "...",
// "stateToken": "..."}, or a batch of no-value changes, {"changes":
// [{"kind", "spec"}, ...], "stateToken": "..."} (geekdojo/geekdojo-brain#1020).
// Answers 409 confirm_needed {error, stateToken} when the change needs an
// acknowledgement the request doesn't carry, 200 {"next":
// "/api/auth/signin?action=<kind>"} when it needs a fresh sign-in, 409
// setup_needed when turning on "require a second step" needs a setup first
// (writeSetupNeeded), else 202 {"job": "<id>"}, or {"jobs": [...]} for a
// batch.
func (s *Server) handleAccountJob(w http.ResponseWriter, r *http.Request) {
	if s.accountRequests == nil {
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codeIdentityNotReady, msgAccountsNotReady, slog.String("cause", "unwired"))
		return
	}
	var req struct {
		Kind       string          `json:"kind"`
		Spec       json.RawMessage `json:"spec"`
		Value      *string         `json:"value"`
		StateToken string          `json:"stateToken"`
		Changes    []accountChange `json:"changes"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, operatorSecretBodyLimit))
	dec.DisallowUnknownFields()
	err := dec.Decode(&req)
	batch := req.Changes != nil
	if err != nil || !batch && req.Kind == "" || batch && (req.Kind != "" || req.Spec != nil || req.Value != nil) {
		// The decoder's own text can quote the body, which may hold the
		// value, so only a fixed cause is logged.
		cause := bodyCause(err)
		switch {
		case err != nil:
		case batch:
			cause = "batch_mixed"
		default:
			cause = "kind_missing"
		}
		s.writeCodedError(w, r, http.StatusBadRequest, codeInvalidRequest, msgInvalidAccountChange, slog.String("cause", cause))
		return
	}
	p, _ := auth.PrincipalFrom(r.Context())
	var ans accounts.Answer
	kind := req.Kind
	if batch {
		ins := make([]accounts.RequestInput, 0, len(req.Changes))
		kinds := make([]string, 0, len(req.Changes))
		for _, c := range req.Changes {
			ins = append(ins, accounts.RequestInput{Kind: c.Kind, Spec: c.Spec})
			kinds = append(kinds, c.Kind)
		}
		kind = strings.Join(kinds, ",")
		ans, err = s.accountRequests.RequestAll(r.Context(), submitter(r), p.Session.SID, ins, req.StateToken)
	} else {
		in := accounts.RequestInput{Kind: req.Kind, Spec: req.Spec, StateToken: req.StateToken}
		if req.Value != nil {
			in.Value, in.HasValue = secret.New([]byte(*req.Value)), true
		}
		ans, err = s.accountRequests.Request(r.Context(), submitter(r), p.Session.SID, in)
	}
	s.writeAccountAnswer(w, r, kind, msgInvalidAccountChange, ans, err)
}

// writeAccountAnswer answers an account change Requests decided, for kind,
// with err, or else ans: a refusal with its code (invalidMsg is the route's
// sentence for a malformed request), 409 confirm_needed or setup_needed,
// 200 {"next"} for a fresh sign-in, else 202 {"job"}, or {"jobs"} for a
// batch. POST /api/accounts/jobs and Profile's /api/me routes share it
// (geekdojo/geekdojo-brain#319).
func (s *Server) writeAccountAnswer(w http.ResponseWriter, r *http.Request, kind, invalidMsg string, ans accounts.Answer, err error) {
	var bad *accounts.InvalidRequest
	var refused *accounts.DefinitionRefused
	switch {
	case err == nil:
	case s.refusedSubmit(w, r, kind, err):
		return
	case errors.As(err, &refused):
		// A group or claim definition its own rules refuse: the rule's code
		// and sentence, and nothing submitted (geekdojo/geekdojo-brain#1021).
		// The record names the kind and the code, never the name.
		s.writeCodedError(w, r, http.StatusBadRequest, refused.Code, refused.Sentence, slog.String("kind", kind))
		return
	case errors.Is(err, accounts.ErrUnknownRequest):
		s.writeCodedError(w, r, http.StatusNotFound, codeUnknownAccountChange, msgUnknownAccountChange, slog.String("kind", kind))
		return
	case errors.As(err, &bad):
		s.writeCodedError(w, r, http.StatusBadRequest, codeInvalidRequest, invalidMsg,
			slog.String("kind", kind), slog.String("cause", bad.Cause))
		return
	case errors.Is(err, accounts.ErrAccountsUpdating):
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codeAccountsUpdating, msgAccountsUpdating, slog.String("kind", kind))
		return
	case errors.Is(err, accounts.ErrAccountsUpdateFailed):
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codeAccountsUpdateFailed, msgAccountsUpdateFailed, slog.String("kind", kind))
		return
	case errors.Is(err, accounts.ErrIdentityUnavailable):
		// Identity isn't ready before the start sweep ran, or the
		// acknowledgement's facts read failed: nothing was submitted
		// (F-1020-07, F-1287-03).
		cause := "acks"
		if errors.Is(err, accounts.ErrIdentityNotReady) {
			cause = "not_ready"
		}
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codeIdentityNotReady, msgAccountsNotReady,
			slog.String("kind", kind), slog.String("cause", cause))
		return
	default:
		// The identity error names the account in its path, so only a
		// fixed cause is logged.
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codeIdentityNotReady, msgAccountsNotReady,
			slog.String("kind", kind), slog.String("cause", "submit"))
		return
	}
	switch {
	case ans.Confirm != nil:
		s.writeConfirmNeeded(w, *ans.Confirm)
	case ans.Setup != nil:
		s.writeSetupNeeded(w, r, *ans.Setup)
	case ans.Fresh != nil:
		next, err := s.auth.PrepareAction(w, r, ans.Fresh.Key(), ans.Fresh)
		if err != nil {
			s.writeCodedError(w, r, http.StatusServiceUnavailable, codeIdentityNotReady, msgAccountsNotReady,
				slog.String("kind", kind), slog.String("cause", "no_signin"))
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"next": next})
	case ans.Jobs != nil:
		ids := make([]string, 0, len(ans.Jobs))
		for _, j := range ans.Jobs {
			ids = append(ids, j.ID)
		}
		writeJSON(w, http.StatusAccepted, map[string][]string{"jobs": ids})
	default:
		writeJSON(w, http.StatusAccepted, map[string]string{"job": ans.Job.ID})
	}
}
