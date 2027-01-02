package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/appsecret"
	"github.com/geekdojo/rasputin-control-plane/api/internal/ghapp"
	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerpools"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secrets"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore/storeswitch"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// The runner pool GitHub App routes' codes (geekdojo/geekdojo-brain#1223).
const (
	codeGitHubAppKeyInvalid          = "github_app_key_invalid"
	codeGitHubAppScopeInvalid        = "github_app_scope_invalid"
	codeGitHubAppConsentRequired     = "github_app_consent_required"
	codeGitHubAppBindingMismatch     = "github_app_binding_mismatch"
	codeGitHubAppRefused             = "github_app_refused"
	codeGitHubAppPermissionsMismatch = "github_app_permissions_mismatch"
	codeGitHubScopeRefused           = "github_scope_refused"
	codeGitHubAppNameInvalid         = "github_app_name_invalid"
	codeGitHubAppNameChanged         = "github_app_name_changed"
	codeGitHubUnavailable            = "github_unavailable"
	codeGitHubAppPublic              = "github_app_public"
	codeGitHubAppSuspended           = "github_app_suspended"
	codeGitHubAppNotGranted          = "github_app_not_granted"
	codeGitHubAppGrantUnchecked      = "github_app_grant_unchecked"
	codeCatalogTileNotFound          = "catalog_tile_not_found"
	codePoolCredentialsUnavailable   = "pool_credentials_unavailable"
	codePoolCredentialsFailed        = "pool_credentials_failed"
)

// The sentences each code carries. None names the key, a JWT or a token.
const (
	msgGitHubAppRequestInvalid   = "The request body must be a JSON object with clientId, installationId, scope, repositoryIds, privateRunnerGroupId, publicRunnerGroupId, scaleSetName, acknowledgeResidualPrivilege and, to import or rotate, privateKey, and be no larger than 16 KiB."
	msgGitHubAppIDsInvalid       = "The clientId or installationId was refused. clientId must be the GitHub App's client ID (it starts Iv23li or Iv1.) or its numeric App ID, not its name or slug: 1 to 64 letters, digits or dots. installationId must be a positive whole number."
	msgGitHubAppKeyInvalid       = "The private key was refused. It must be the GitHub App's own RSA private key, of at least 2048 bits, in one unencrypted PEM block; a first binding needs one."
	msgGitHubAppScopeInvalid     = "Repository scope names 1 to 500 distinct repository IDs and no runner group; organization scope names a privateRunnerGroupId, a publicRunnerGroupId, or both (positive and different), no repository IDs, and needs an organization account."
	msgGitHubAppNameInvalid      = "The scaleSetName was refused. It must be 1 to 64 letters, digits, dots, dashes or underscores, or 1 to 57 when a public group is bound (Rasputin adds -public for that group's set)."
	msgGitHubAppNameChanged      = "The scaleSetName differs from the bound one. A bound name cannot change; revoke the binding and bind again to rename it."
	msgGitHubAppBindingMismatch  = "The request names another GitHub App or installation than the one bound to this app, or GitHub reports another account or App. Revoke the binding first to bind another."
	msgGitHubAppRefused          = "GitHub refused the App's key, or did not list exactly the one installation named. The api log names the cause."
	msgGitHubUnavailable         = "GitHub could not be reached, or answered with an error. Try again later."
	msgGitHubAppStoreUnavailable = "The secret store could not save or read the GitHub App binding. The api log names the cause."
	msgGitHubAppServiceOff       = "This control plane cannot bind a GitHub App: the service is not wired. The api log names the cause."
	msgGitHubAppSaveFailed       = "The GitHub App binding could not be saved. The api log names the cause."
	msgGitHubAppSuspended        = "A key rotation did not finish, so the binding issues no token. Import the key again to finish it."
	// The tile discover's own answers (geekdojo/geekdojo-brain#1233): no app
	// exists yet, so neither says "app".
	msgGitHubAppTileNotGranted     = "This control plane has not recorded a runner-pool version of this catalog tile from a signed catalog, so it cannot set up a runner pool from it."
	msgGitHubAppTileGrantUnchecked = "This control plane could not check whether it has recorded a runner-pool version of this catalog tile, so it cannot set up a runner pool from it now. Try again; the api log names the cause."
	msgCatalogTileIDInvalid        = "No catalog tile has that ID. A tile ID is 1 to 63 lowercase letters, digits or dashes, and does not start or end with a dash."
)

// gitHubAppBodyLimit caps the PUT body: a PEM key is about 1.7 KiB, and 500
// repository IDs fit with room to spare.
const gitHubAppBodyLimit = 16 << 10

// poolCredentials is the business service the GitHub App routes call
// (*ghapp.Service).
type poolCredentials interface {
	Bind(ctx context.Context, user, appID string, req ghapp.BindRequest) (ghapp.Binding, error)
	Revoke(ctx context.Context, user, appID string) error
	Discover(ctx context.Context, user, appID string, req ghapp.DiscoverRequest) (ghapp.Discovery, error)
	DiscoverForTile(ctx context.Context, user, tileID string, req ghapp.DiscoverRequest) (ghapp.Discovery, error)
	Status(ctx context.Context, appID string) (ghapp.StatusView, error)
}

// SetPoolCredentials wires the runner pool GitHub App service
// (geekdojo/geekdojo-brain#1223). Unset, both routes answer 503.
func (s *Server) SetPoolCredentials(p poolCredentials) { s.poolCredentials = p }

// runnerPoolViewer is the runner pool's owner read (*runnerpools.Service).
type runnerPoolViewer interface {
	View(ctx context.Context, appID string) (runnerpools.View, error)
	Candidates(ctx context.Context, appID string) (runnerpools.CandidatesView, error)
	NewPoolCandidates(ctx context.Context) (runnerpools.NewPoolView, error)
}

// SetRunnerPools wires the runner pool's owner read
// (geekdojo/geekdojo-brain#1228). Unset, the route answers 503.
func (s *Server) SetRunnerPools(v runnerPoolViewer) { s.runnerPools = v }

// The owner read's codes and sentences.
const (
	codeRunnerPoolsUnavailable = "runner_pools_unavailable"
	codeRunnerPoolsFailed      = "runner_pools_failed"
	msgRunnerPoolsServiceOff   = "This control plane cannot show runner pools: the service is not wired. The api log names the cause."
	msgRunnerPoolsFailed       = "The runner pool could not be read. The api log names the cause."
)

// handleGetRunnerPool is GET /api/apps/{id}/runner-pool: the pool's
// settings, its boards, the grant's status and reason, and the statements
// the console shows before a switch is turned on (ARCH-PARITY). Changes go
// through POST /api/jobs (runner_pool.set_members, set_network, set_limit).
func (s *Server) handleGetRunnerPool(w http.ResponseWriter, r *http.Request) {
	id, ok := s.operatorSecretAppID(w, r)
	if !ok || !s.runnerPoolsWired(w, r, appIDAttr(id)) {
		return
	}
	v, err := s.runnerPools.View(r.Context(), id)
	s.writeRunnerPoolRead(w, r, v, err, appIDAttr(id))
}

// runnerPoolsWired answers 503 when main did not wire the service: a
// composition-root fault, logged at ERROR.
func (s *Server) runnerPoolsWired(w http.ResponseWriter, r *http.Request, subject ...slog.Attr) bool {
	if s.runnerPools != nil {
		return true
	}
	s.writeCodedFailure(w, r, http.StatusServiceUnavailable, codeRunnerPoolsUnavailable, msgRunnerPoolsServiceOff,
		append(subject, slog.Bool("configfault", true))...)
	return false
}

// writeRunnerPoolRead answers a runner pool read of subject (its app_id
// log field, none for a new pool): v, 404 for an absent app, or 500 with a fixed
// sentence and the cause in the log.
func (s *Server) writeRunnerPoolRead(w http.ResponseWriter, r *http.Request, v any, err error, subject ...slog.Attr) {
	switch {
	case errors.Is(err, runnerpools.ErrNoApp):
		s.writeCodedError(w, r, http.StatusNotFound, codeAppNotFound, msgAppNotFound, subject...)
	case err != nil:
		s.writeCodedFailure(w, r, http.StatusInternalServerError, codeRunnerPoolsFailed, msgRunnerPoolsFailed,
			append(subject, slog.String("err", err.Error()))...)
	default:
		writeJSON(w, http.StatusOK, v)
	}
}

// gitHubAppRequest is the PUT body. The key travels only here: never in the
// URL, and nothing echoes it.
type gitHubAppRequest struct {
	ClientID                     string  `json:"clientId"`
	InstallationID               int64   `json:"installationId"`
	PrivateKey                   *string `json:"privateKey"`
	Scope                        string  `json:"scope"`
	RepositoryIDs                []int64 `json:"repositoryIds"`
	PrivateRunnerGroupID         int64   `json:"privateRunnerGroupId"`
	PublicRunnerGroupID          int64   `json:"publicRunnerGroupId"`
	ScaleSetName                 string  `json:"scaleSetName"`
	AcknowledgeResidualPrivilege bool    `json:"acknowledgeResidualPrivilege"`
}

// PUT /api/apps/{id}/runner-pool/github-app
// Imports, rotates or re-scopes the app's GitHub App binding and answers the
// Binding, which never holds the key.
func (s *Server) handlePutRunnerPoolGitHubApp(w http.ResponseWriter, r *http.Request) {
	id, ok := s.operatorSecretAppID(w, r)
	if !ok || !s.poolCredentialsWired(w, r, appIDAttr(id)) {
		return
	}
	req, err := decodeGitHubAppRequest(http.MaxBytesReader(w, r.Body, gitHubAppBodyLimit))
	if err != nil {
		// The decoder's text can quote the body, which holds the key, so
		// only a fixed cause is logged.
		s.writeCodedError(w, r, http.StatusBadRequest, codeInvalidRequest, msgGitHubAppRequestInvalid,
			slog.String("app_id", id), slog.String("cause", gitHubAppBodyCause(err)))
		return
	}
	b, err := s.poolCredentials.Bind(r.Context(), userName(r), id, req)
	req.PrivateKey.Destroy()
	if err != nil {
		s.writeGitHubAppError(w, r, appIDAttr(id), ghapp.Scope(req.Scope), err)
		return
	}
	writeJSON(w, http.StatusOK, b)
}

// DELETE /api/apps/{id}/runner-pool/github-app
// Deletes the binding and every version of its key: 204, present or absent,
// with or without the app's row.
func (s *Server) handleDeleteRunnerPoolGitHubApp(w http.ResponseWriter, r *http.Request) {
	id, ok := s.operatorSecretAppID(w, r)
	if !ok || !s.poolCredentialsWired(w, r, appIDAttr(id)) {
		return
	}
	if err := s.poolCredentials.Revoke(r.Context(), userName(r), id); err != nil {
		s.writeGitHubAppError(w, r, appIDAttr(id), "", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// poolCredentialsWired answers 503 when main did not wire the service: a
// composition-root fault, logged at ERROR.
func (s *Server) poolCredentialsWired(w http.ResponseWriter, r *http.Request, subject slog.Attr) bool {
	if s.poolCredentials != nil {
		return true
	}
	s.writeCodedFailure(w, r, http.StatusServiceUnavailable, codePoolCredentialsUnavailable, msgGitHubAppServiceOff,
		subject, slog.Bool("configfault", true))
	return false
}

// errGitHubAppBody is a body that is not one JSON object of the request's
// fields alone.
var errGitHubAppBody = errors.New("github app request: not one JSON object of the request's fields")

// decodeGitHubAppRequest decodes the PUT body strictly.
func decodeGitHubAppRequest(body io.Reader) (ghapp.BindRequest, error) {
	var w gitHubAppRequest
	if err := decodeGitHubAppBody(body, &w); err != nil {
		return ghapp.BindRequest{}, err
	}
	req := ghapp.BindRequest{ClientID: w.ClientID, InstallationID: w.InstallationID, Scope: ghapp.Scope(w.Scope),
		RepositoryIDs: w.RepositoryIDs, PrivateRunnerGroupID: w.PrivateRunnerGroupID, PublicRunnerGroupID: w.PublicRunnerGroupID,
		ScaleSetName: w.ScaleSetName, AcknowledgeResidualPrivilege: w.AcknowledgeResidualPrivilege}
	req.PrivateKey = keyOf(w.PrivateKey)
	return req, nil
}

// decodeGitHubAppBody decodes a GitHub App route's body into v strictly: one
// object, only v's fields, nothing after it. The read bytes are cleared.
func decodeGitHubAppBody(body io.Reader, v any) error {
	raw, err := io.ReadAll(body)
	if err != nil {
		return err
	}
	defer clear(raw)
	if len(bytes.TrimSpace(raw)) == 0 {
		return io.EOF
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return errGitHubAppBody
	}
	if _, err := dec.Token(); err != io.EOF {
		return errGitHubAppBody
	}
	return nil
}

// keyOf is a body's key as a secret, or the zero Value when it has none.
func keyOf(k *string) secret.Value {
	if k == nil || *k == "" {
		return secret.Value{}
	}
	return secret.New([]byte(*k))
}

// gitHubAppBodyCause is bodyCause for the GitHub App request.
func gitHubAppBodyCause(err error) string {
	if errors.Is(err, errGitHubAppBody) {
		return "body_not_request"
	}
	return bodyCause(err)
}

// gitHubAppReply is a GitHub App route's refusal: its status, code and sentence,
// the log fields, and whether it is a failure the caller cannot fix (ERROR)
// rather than a refusal the owner can (WARN).
type gitHubAppReply struct {
	status  int
	code    string
	msg     string
	attrs   []slog.Attr
	failure bool
}

// gitHubAppAnswer maps the service's error to its answer: the one mapping the
// PUT, the DELETE, discovery and Status's check all use.
func gitHubAppAnswer(err error, scope ghapp.Scope) gitHubAppReply {
	var at []slog.Attr
	var pe *ghapp.PermissionsError
	var ge *ghapp.GitHubError
	var se *secretstore.Error
	var sce *ghapp.ScopeError
	var ape *ghapp.AppPublicError
	if errors.As(err, &ge) {
		at = append(at, ge.LogAttrs()...)
	}
	refused := func(status int, code, msg string, more ...slog.Attr) gitHubAppReply {
		return gitHubAppReply{status: status, code: code, msg: msg, attrs: append(at, more...)}
	}
	failed := func(status int, code, msg string, more ...slog.Attr) gitHubAppReply {
		return gitHubAppReply{status: status, code: code, msg: msg, attrs: append(at, more...), failure: true}
	}
	switch {
	case errors.Is(err, ghapp.ErrTileGrantUnchecked):
		// First, so the store error it wraps can never match another case.
		return failed(http.StatusServiceUnavailable, codeGitHubAppGrantUnchecked, msgGitHubAppTileGrantUnchecked,
			slog.String("cause", "tile_grant_unchecked"), slog.String("err", err.Error()))
	case errors.Is(err, ghapp.ErrConsentRequired):
		return refused(http.StatusBadRequest, codeGitHubAppConsentRequired, ghapp.NewResidualPrivilege(scope).Message)
	case errors.Is(err, ghapp.ErrNoApp), errors.Is(err, ghapp.ErrNotGranted), errors.Is(err, apps.ErrAppNotFound), errors.Is(err, secrets.ErrNoSuchApp):
		return refused(http.StatusNotFound, codeAppNotFound, msgAppNotFound, slog.String("cause", gitHubAppCause(err)))
	case errors.Is(err, ghapp.ErrTileNotGranted):
		return refused(http.StatusNotFound, codeGitHubAppNotGranted, msgGitHubAppTileNotGranted, slog.String("cause", "tile_not_granted"))
	case errors.Is(err, ghapp.ErrRequestInvalid):
		return refused(http.StatusBadRequest, codeInvalidRequest, msgGitHubAppIDsInvalid, slog.String("cause", "ids_invalid"))
	case errors.Is(err, ghapp.ErrKeyInvalid):
		return refused(http.StatusBadRequest, codeGitHubAppKeyInvalid, msgGitHubAppKeyInvalid)
	case errors.Is(err, ghapp.ErrNameInvalid):
		return refused(http.StatusBadRequest, codeGitHubAppNameInvalid, msgGitHubAppNameInvalid)
	case errors.Is(err, ghapp.ErrNameChanged):
		return refused(http.StatusConflict, codeGitHubAppNameChanged, msgGitHubAppNameChanged)
	case errors.As(err, &ape):
		return refused(http.StatusUnprocessableEntity, codeGitHubAppPublic, ape.Sentence())
	case errors.Is(err, ghapp.ErrSuspended):
		return refused(http.StatusConflict, codeGitHubAppSuspended, msgGitHubAppSuspended)
	case errors.As(err, &sce):
		return refused(http.StatusUnprocessableEntity, codeGitHubScopeRefused, sce.Sentence(), sce.LogAttrs()...)
	case errors.Is(err, ghapp.ErrScopeInvalid):
		return refused(http.StatusBadRequest, codeGitHubAppScopeInvalid, msgGitHubAppScopeInvalid)
	case errors.Is(err, ghapp.ErrBindingMismatch):
		return refused(http.StatusConflict, codeGitHubAppBindingMismatch, msgGitHubAppBindingMismatch)
	case errors.Is(err, secrets.ErrConflict):
		return refused(http.StatusConflict, codeSecretWriteConflict, msgSecretWriteConflict)
	case errors.As(err, &pe):
		return refused(http.StatusUnprocessableEntity, codeGitHubAppPermissionsMismatch, pe.Sentence(), pe.LogAttrs()...)
	case errors.Is(err, ghapp.ErrRefused):
		return refused(http.StatusUnprocessableEntity, codeGitHubAppRefused, msgGitHubAppRefused)
	case errors.Is(err, ghapp.ErrUnavailable):
		return failed(http.StatusServiceUnavailable, codeGitHubUnavailable, msgGitHubUnavailable)
	case errors.As(err, &se):
		return failed(http.StatusServiceUnavailable, appsecret.CodeStoreUnavailable, msgGitHubAppStoreUnavailable, se.LogAttrs()...)
	case errors.Is(err, storeswitch.ErrNoStore), errors.Is(err, ghapp.ErrStoredInvalid):
		return failed(http.StatusServiceUnavailable, appsecret.CodeStoreUnavailable, msgGitHubAppStoreUnavailable,
			slog.String("cause", gitHubAppCause(err)))
	}
	return failed(http.StatusInternalServerError, codePoolCredentialsFailed, msgGitHubAppSaveFailed, slog.String("err", err.Error()))
}

// writeGitHubAppError writes err's answer for subject (the app_id or
// tile_id log field). Refusals the owner can fix log at WARN; GitHub or the
// store failing logs at ERROR.
func (s *Server) writeGitHubAppError(w http.ResponseWriter, r *http.Request, subject slog.Attr, scope ghapp.Scope, err error) {
	a := gitHubAppAnswer(err, scope)
	at := append([]slog.Attr{subject}, a.attrs...)
	if a.failure {
		s.writeCodedFailure(w, r, a.status, a.code, a.msg, at...)
		return
	}
	s.writeCodedError(w, r, a.status, a.code, a.msg, at...)
}

// appIDAttr is an app route's subject log field.
func appIDAttr(id string) slog.Attr { return slog.String("app_id", id) }

// gitHubAppCause is the fixed cause of a not-found or store answer.
func gitHubAppCause(err error) string {
	switch {
	case errors.Is(err, ghapp.ErrNotGranted):
		return "not_granted"
	case errors.Is(err, storeswitch.ErrNoStore):
		return "no_store"
	case errors.Is(err, ghapp.ErrStoredInvalid):
		return "stored_invalid"
	}
	return "no_app"
}
