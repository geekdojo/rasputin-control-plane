package api

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/geekdojo/rasputin-control-plane/api/internal/ghapp"
)

// The runner pool setup reads (geekdojo/geekdojo-brain#1233): discovery of a
// GitHub App before it is bound, the binding's status, and the boards a pool
// may use. Every rule they show lives in ghapp and runnerpools (ARCH-PARITY);
// these handlers decode, call and map.

// gitHubAppDiscoverRequest is the discover body. The key is optional: with
// none, discovery uses the stored key of the same App and installation. The
// selection is optional: with one, the answer carries its preview.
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

// POST /api/apps/{id}/runner-pool/github-app/discover
// Reads what the App can reach and, for a selection, what binding it would
// give, writing nothing. The key is destroyed after the call and never
// echoed.
func (s *Server) handlePostRunnerPoolGitHubAppDiscover(w http.ResponseWriter, r *http.Request) {
	id, ok := s.operatorSecretAppID(w, r)
	if !ok || !s.poolCredentialsWired(w, r, id) {
		return
	}
	var b gitHubAppDiscoverRequest
	if err := decodeGitHubAppBody(http.MaxBytesReader(w, r.Body, gitHubAppBodyLimit), &b); err != nil {
		// The decoder's text can quote the body, which holds the key, so
		// only a fixed cause is logged.
		s.writeCodedError(w, r, http.StatusBadRequest, codeInvalidRequest, msgGitHubAppRequestInvalid,
			slog.String("app_id", id), slog.String("cause", gitHubAppBodyCause(err)))
		return
	}
	req := ghapp.DiscoverRequest{ClientID: b.ClientID, InstallationID: b.InstallationID, PrivateKey: keyOf(b.PrivateKey),
		Scope: ghapp.Scope(b.Scope), RepositoryIDs: b.RepositoryIDs, PrivateRunnerGroupID: b.PrivateRunnerGroupID,
		PublicRunnerGroupID: b.PublicRunnerGroupID, ScaleSetName: b.ScaleSetName}
	d, err := s.poolCredentials.Discover(r.Context(), userName(r), id, req)
	req.PrivateKey.Destroy()
	if err != nil {
		s.writeGitHubAppError(w, r, id, req.Scope, err)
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
	if !ok || !s.poolCredentialsWired(w, r, id) {
		return
	}
	v, err := s.poolCredentials.Status(r.Context(), id)
	if err != nil {
		s.writeGitHubAppError(w, r, id, "", err)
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
	if !ok || !s.runnerPoolsWired(w, r, id) {
		return
	}
	v, err := s.runnerPools.Candidates(r.Context(), id)
	s.writeRunnerPoolRead(w, r, id, v, err)
}
