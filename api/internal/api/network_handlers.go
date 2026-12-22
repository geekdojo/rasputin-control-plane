package api

import (
	"context"
	"errors"
	"log/slog"
	"mime"
	"net/http"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/radius"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// A person's own network credentials (geekdojo/geekdojo-brain#1044,
// Identity 9.3), on the console: a network password and Wi-Fi certificates.
// Each request is decided by the service (radius.Credentials) and then held
// through a fresh sign-in; its job is submitted only when the person comes
// back from it (the service's action), so a request never followed by a
// fresh sign-in leaves no job (C14). An issued file is fetched once, by its
// owner, from the console session that asked for it.

const (
	codeNetworkFileNotFound = "not_found"

	msgNetworkPasswordBody  = "The request body must be a JSON object with a string field, password, and be no larger than 2 KiB."
	msgNetworkCertBody      = "The request body must be a JSON object with string fields platform, name and importPassword, and be no larger than 2 KiB."
	msgNetworkCheckDown     = "Rasputin can't check passwords right now, so the network password wasn't set."
	msgNetworkFileNotFound  = "There's no Wi-Fi certificate file to download for this job. A file can be downloaded once, from the session that asked for it."
	netCredentialsNotWired  = "unwired"
	netCredentialsNoSignIn  = "no_signin"
	netCredentialsIdentity  = "identity"
	netCredentialsDenyList  = "deny_list"
	netCredentialsFetchMiss = "not_held"
)

// NetworkCredentials decides a person's network credential requests and
// hands out an issued file (*radius.Credentials).
type NetworkCredentials interface {
	// CheckPassword and CheckIssue decide a request and, allowed, return
	// what the fresh sign-in holds, which then owns the request's secret.
	CheckPassword(ctx context.Context, p auth.Principal, pw secret.Value) (*radius.PasswordPayload, error)
	CheckIssue(ctx context.Context, p auth.Principal, in radius.IssueRequest) (*radius.IssuePayload, error)
	TakeDownload(jobID, sub string, session auth.SessionRef) (radius.DeviceFile, bool)
}

// SetNetworkCredentials installs the network credentials, under keycloak
// only; until then the three routes answer 503 identity_not_ready.
func (s *Server) SetNetworkCredentials(c NetworkCredentials) { s.netCreds = c }

// writeNetworkRefusal answers a request the service refused, with a fixed
// cause in the record and never the body.
func (s *Server) writeNetworkRefusal(w http.ResponseWriter, r *http.Request, err error) {
	var refused *radius.Refused
	switch {
	case errors.As(err, &refused):
		status := http.StatusBadRequest
		if refused.Code == radius.CodeNotPermitted {
			status = http.StatusForbidden
		}
		s.writeCodedError(w, r, status, refused.Code, refused.Sentence)
	case errors.Is(err, radius.ErrDenyListUnreadable):
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codePasswordCheckUnavailable, msgNetworkCheckDown,
			slog.String("cause", netCredentialsDenyList))
	default:
		// The identity error names the account in its path, so only a fixed
		// cause is logged.
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codeIdentityNotReady, msgAccountsNotReady,
			slog.String("cause", netCredentialsIdentity))
	}
}

// prepareNetwork holds payload through the fresh sign-in of kind and
// answers 200 {"next"}.
func (s *Server) prepareNetwork(w http.ResponseWriter, r *http.Request, kind string, payload auth.ActionPayload) {
	next, err := s.auth.PrepareAction(w, r, kind, payload)
	if err != nil {
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codeIdentityNotReady, msgAccountsNotReady,
			slog.String("cause", netCredentialsNoSignIn))
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"next": next})
}

// POST /api/me/network/password
// Body: {"password": "…"}. Answers 200 {"next": "/api/auth/signin?action=
// accounts.set_network_password"}, where the browser goes for the fresh
// sign-in.
func (s *Server) handleNetworkPassword(w http.ResponseWriter, r *http.Request) {
	if s.netCreds == nil {
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codeIdentityNotReady, msgAccountsNotReady,
			slog.String("cause", netCredentialsNotWired))
		return
	}
	var req struct {
		Password *string `json:"password"`
	}
	// decodeMe returns a fixed cause: the decoder's own text can quote the
	// body, which holds a password.
	if cause := decodeMe(w, r, &req, false); cause != "" || req.Password == nil {
		if cause == "" {
			cause = "password_missing"
		}
		s.writeCodedError(w, r, http.StatusBadRequest, codeInvalidRequest, msgNetworkPasswordBody, slog.String("cause", cause))
		return
	}
	p, _ := auth.PrincipalFrom(r.Context())
	pw := secret.New([]byte(*req.Password))
	payload, err := s.netCreds.CheckPassword(r.Context(), p, pw)
	if err != nil {
		pw.Destroy()
		s.writeNetworkRefusal(w, r, err)
		return
	}
	s.prepareNetwork(w, r, accounts.KindSetNetworkPassword, payload)
}

// POST /api/me/network/certificates
// Body: {"platform": "apple|windows|linux", "name": "…", "importPassword":
// "…"}. Answers 200 {"next": "/api/auth/signin?action=
// accounts.issue_device_certificate"}; the job the fresh sign-in submits
// holds the file for POST …/{jobId}/download.
func (s *Server) handleNetworkCertificate(w http.ResponseWriter, r *http.Request) {
	if s.netCreds == nil {
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codeIdentityNotReady, msgAccountsNotReady,
			slog.String("cause", netCredentialsNotWired))
		return
	}
	var req struct {
		Platform       *string `json:"platform"`
		Name           *string `json:"name"`
		ImportPassword *string `json:"importPassword"`
	}
	if cause := decodeMe(w, r, &req, false); cause != "" || req.Platform == nil || req.Name == nil || req.ImportPassword == nil {
		if cause == "" {
			cause = "field_missing"
		}
		s.writeCodedError(w, r, http.StatusBadRequest, codeInvalidRequest, msgNetworkCertBody, slog.String("cause", cause))
		return
	}
	p, _ := auth.PrincipalFrom(r.Context())
	// CheckIssue refuses a platform it does not know, first.
	in := radius.IssueRequest{Platform: radius.Platform(*req.Platform), Name: *req.Name, ImportPassword: secret.New([]byte(*req.ImportPassword))}
	payload, err := s.netCreds.CheckIssue(r.Context(), p, in)
	if err != nil {
		in.ImportPassword.Destroy()
		s.writeNetworkRefusal(w, r, err)
		return
	}
	s.prepareNetwork(w, r, accounts.KindIssueDeviceCertificate, payload)
}

// POST /api/me/network/certificates/{jobId}/download
// Answers 200 with the file, once, to its owner from the console session
// that asked for it, and 404 to anyone else, any other session and a second
// fetch. The gate records it (F-1044-04): the file holds a key.
func (s *Server) handleNetworkDownload(w http.ResponseWriter, r *http.Request) {
	if s.netCreds == nil {
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codeIdentityNotReady, msgAccountsNotReady,
			slog.String("cause", netCredentialsNotWired))
		return
	}
	p, _ := auth.PrincipalFrom(r.Context())
	f, ok := s.netCreds.TakeDownload(r.PathValue("jobId"), p.Sub, p.Session)
	if !ok {
		s.writeCodedError(w, r, http.StatusNotFound, codeNetworkFileNotFound, msgNetworkFileNotFound,
			slog.String("cause", netCredentialsFetchMiss))
		return
	}
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Type", f.ContentType)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": f.FileName}))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(f.Body) // the client gone mid-write leaves nothing to answer
}
