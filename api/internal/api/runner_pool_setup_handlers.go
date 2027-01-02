package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/geekdojo/rasputin-control-plane/api/internal/catalog"
	"github.com/geekdojo/rasputin-control-plane/api/internal/ghapp"
	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerpools"
)

// The runner pool setup reads (geekdojo/geekdojo-brain#1233): discovery of a
// GitHub App before it is bound, for an app or a catalog tile, the binding's
// status, and the boards a pool, or a new pool, may use. Every rule they show lives in ghapp and runnerpools (ARCH-PARITY);
// these handlers decode, call and map.

// gitHubAppDiscoverRequest is the discover body. The key is optional: with
// none, discovery uses the stored key of the same App and installation. The
// installation ID is optional: with none, discovery uses the bound one, or
// the App's one installation. The selection is optional: with one, the
// answer carries its preview.
type gitHubAppDiscoverRequest struct {
	ClientID             string  `json:"clientId"`
	InstallationID       int64   `json:"installationId"`
	PrivateKey           *string `json:"privateKey"`
	Scope                string  `json:"scope"`
	RepositoryIDs        []int64 `json:"repositoryIds"`
	PrivateRunnerGroupID int64   `json:"privateRunnerGroupId"`
	PublicRunnerGroupID  int64   `json:"publicRunnerGroupId"`
	ScaleSetName         string  `json:"scaleSetName"`
}

// discoverFunc is one of the service's two discovery entries.
type discoverFunc func(ctx context.Context, user, subjectID string, req ghapp.DiscoverRequest) (ghapp.Discovery, error)

// POST /api/apps/{id}/runner-pool/github-app/discover
// Reads what the App can reach and, for a selection, what binding it would
// give, writing nothing. The key is destroyed after the call and never
// echoed.
func (s *Server) handlePostRunnerPoolGitHubAppDiscover(w http.ResponseWriter, r *http.Request) {
	id, ok := s.operatorSecretAppID(w, r)
	if !ok || !s.poolCredentialsWired(w, r, appIDAttr(id)) {
		return
	}
	s.serveGitHubAppDiscover(w, r, id, appIDAttr(id), s.poolCredentials.Discover)
}

// POST /api/catalog/{id}/runner-pool/github-app/discover
// Discovery for a catalog tile's setup, before any app of it exists
// (geekdojo/geekdojo-brain#1233): the same body, answer and mapping as the
// app route, with the key required and nothing written. A malformed tile ID
// and a tile that is not granted are 404 with the tile's own sentences.
func (s *Server) handlePostCatalogRunnerPoolDiscover(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !catalog.ValidDNSLabel(id) {
		s.writeCodedError(w, r, http.StatusNotFound, codeCatalogTileNotFound, msgCatalogTileIDInvalid, slog.String("cause", "id_invalid"))
		return
	}
	if !s.poolCredentialsWired(w, r, slog.String("tile_id", id)) {
		return
	}
	s.serveGitHubAppDiscover(w, r, id, slog.String("tile_id", id), s.poolCredentials.DiscoverForTile)
}

// serveGitHubAppDiscover decodes the discover body strictly, calls discover
// for id, destroys the key, and answers the discovery or its refusal, logged
// under subject.
func (s *Server) serveGitHubAppDiscover(w http.ResponseWriter, r *http.Request, id string, subject slog.Attr, discover discoverFunc) {
	var b gitHubAppDiscoverRequest
	if err := decodeGitHubAppBody(http.MaxBytesReader(w, r.Body, gitHubAppBodyLimit), &b); err != nil {
		// The decoder's text can quote the body, which holds the key, so
		// only a fixed cause is logged.
		s.writeCodedError(w, r, http.StatusBadRequest, codeInvalidRequest, msgGitHubAppRequestInvalid,
			subject, slog.String("cause", gitHubAppBodyCause(err)))
		return
	}
	req := ghapp.DiscoverRequest{ClientID: b.ClientID, InstallationID: b.InstallationID, PrivateKey: keyOf(b.PrivateKey),
		Scope: ghapp.Scope(b.Scope), RepositoryIDs: b.RepositoryIDs, PrivateRunnerGroupID: b.PrivateRunnerGroupID,
		PublicRunnerGroupID: b.PublicRunnerGroupID, ScaleSetName: b.ScaleSetName}
	d, err := discover(r.Context(), userName(r), id, req)
	req.PrivateKey.Destroy()
	if err != nil {
		s.writeGitHubAppError(w, r, subject, req.Scope, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

// gitHubAppCheck is Status's check: ok, or the code and sentence the PUT
// would answer for the same refusal, with a scope refusal's reason
// (group_widened is the one the console reviews by name).
type gitHubAppCheck struct {
	OK      bool   `json:"ok"`
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

// gitHubAppStatus is the GET answer.
type gitHubAppStatus struct {
	ghapp.StatusView
	Check *gitHubAppCheck `json:"check,omitempty"`
}

// GET /api/apps/{id}/runner-pool/github-app
// The binding, never its key, and whether it would issue a token now. A
// refusal is 200 with check.ok false; only the grant, the app or the store
// failing is an error.
func (s *Server) handleGetRunnerPoolGitHubApp(w http.ResponseWriter, r *http.Request) {
	id, ok := s.operatorSecretAppID(w, r)
	if !ok || !s.poolCredentialsWired(w, r, appIDAttr(id)) {
		return
	}
	v, err := s.poolCredentials.Status(r.Context(), id)
	if err != nil {
		s.writeGitHubAppError(w, r, appIDAttr(id), "", err)
		return
	}
	out := gitHubAppStatus{StatusView: v}
	if v.Bound {
		out.Check = &gitHubAppCheck{OK: v.Check == nil}
		if v.Check != nil {
			a := gitHubAppAnswer(v.Check, "")
			out.Check.Code, out.Check.Message = a.code, a.msg
			if se := (*ghapp.ScopeError)(nil); errors.As(v.Check, &se) {
				out.Check.Reason = se.Reason
			}
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// GET /api/apps/{id}/runner-pool/candidates
// Every node a pool could list, each with the refusal set_members would give
// it. It needs nodes.read, which the pool's own read does not.
func (s *Server) handleGetRunnerPoolCandidates(w http.ResponseWriter, r *http.Request) {
	id, ok := s.operatorSecretAppID(w, r)
	if !ok || !s.runnerPoolsWired(w, r, appIDAttr(id)) {
		return
	}
	v, err := s.runnerPools.Candidates(r.Context(), id)
	s.writeRunnerPoolRead(w, r, v, err, appIDAttr(id))
}

// GET /api/runner-pool/candidates
// Every node a new pool could take, before its app exists
// (geekdojo/geekdojo-brain#1233), each with the refusal set_members would
// give it, with the network a new pool starts with and how many nodes a pool
// takes. It needs nodes.read, as the app's candidates read does.
func (s *Server) handleGetNewRunnerPoolCandidates(w http.ResponseWriter, r *http.Request) {
	if !s.runnerPoolsWired(w, r) {
		return
	}
	v, err := s.runnerPools.NewPoolCandidates(r.Context())
	s.writeRunnerPoolRead(w, r, newRunnerPoolCandidates{NewPoolView: v, Statements: ghapp.Statements()}, err)
}

// newRunnerPoolCandidates is A3's answer: the new pool's candidates and
// defaults, and the setup statements, so the drawer explains why the App
// must be private before the owner pastes anything (TC-1233-33).
type newRunnerPoolCandidates struct {
	runnerpools.NewPoolView
	Statements ghapp.SetupStatements `json:"statements"`
}
