package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/outside"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/signingkey"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/setup"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// The outside apps and devices (geekdojo/geekdojo-brain#1032, Identity
// 7.8): an administrator reads the sign-in addresses and certificates an
// outside server or SAML device needs, adds, edits and removes one, and
// marks a device as having the new signing certificate after a rotation.

// OutsideApps is the outside apps' business service (*outside.Service).
type OutsideApps interface {
	CheckAdd(ctx context.Context, in outside.Input) (*outside.Payload, error)
	CheckEdit(ctx context.Context, id string, in outside.Input) (*outside.Payload, error)
	CheckRemove(ctx context.Context, id string) (outside.RemoveSpec, error)
	Submit(ctx context.Context, by authz.Submitter, kind string, pl *outside.Payload) (*jobs.Job, error)
	SubmitRemove(ctx context.Context, by authz.Submitter, spec outside.RemoveSpec) (*jobs.Job, error)
	List(ctx context.Context) ([]outside.View, error)
	Requirement(mode setup.Mode, domain string) string
	Notes() []string
}

// Reimports lists the SAML devices that must import the signing
// certificate again (*signingkey.Keeper).
type Reimports interface {
	Reimport(ctx context.Context) ([]signingkey.Device, error)
}

// SigningCert is the recorded signing key's certificate
// (*signingkey.Keeper).
type SigningCert interface {
	Certificate(ctx context.Context) ([]byte, error)
}

// ModeReader reads a setting (*setup.Store): the network mode, here.
type ModeReader interface {
	Get(ctx context.Context, key string) (string, error)
}

// SetOutsideApps installs the outside apps' service, under keycloak only.
func (s *Server) SetOutsideApps(o OutsideApps) { s.outsideApps = o }

// SetReimport installs the re-import list, under keycloak only.
func (s *Server) SetReimport(r Reimports) { s.reimports = r }

// SetSigningCert installs the signing certificate's read, under keycloak
// only.
func (s *Server) SetSigningCert(c SigningCert) { s.signingCert = c }

// SetModeReader installs the network mode's read.
func (s *Server) SetModeReader(m ModeReader) { s.modeReader = m }

const (
	msgOutsideNotReady   = "The sign-in service isn't ready, so outside apps and devices can't be read or changed. Try again."
	msgOutsideUnread     = "The sign-in settings could not be read. Try again."
	msgOutsideStoreDown  = "Saving a client secret needs the cluster's secret store, which isn't available. Use PKCE, or try again once it is."
	msgOutsideNotRecord  = "The signing key isn't the one Rasputin recorded, so its certificate isn't offered. See the signing-key alert."
	msgOutsideBody       = "The request body must be a JSON object with fields kind, protocol, name and its addresses, and be no larger than 128 KiB."
	msgReimportBody      = `The request must be {"clientId": "..."} and nothing else.`
	codeOutsideKeyChange = "signing_key_not_recorded"
	codeOutsideStoreDown = "secret_store_unavailable"

	outsideBodyLimit = 128 << 10
)

// outsideWired answers 503 identity_not_ready, cause unwired, and reports
// false until every collaborator the six routes read is installed.
func (s *Server) outsideWired(w http.ResponseWriter, r *http.Request) bool {
	if s.outsideApps == nil || s.reimports == nil || s.signingCert == nil || s.modeReader == nil {
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codeIdentityNotReady, msgOutsideNotReady, slog.String("cause", "unwired"))
		return false
	}
	return true
}

// outsideAddresses are the sign-in addresses an outside client is set up
// with, all derived from the app door's issuer.
type outsideAddresses struct {
	Issuer       string `json:"issuer"`
	Discovery    string `json:"discovery"`
	SAMLMetadata string `json:"samlMetadata"`
	SAMLSignIn   string `json:"samlSignIn"`
}

// identityClientsBody is GET /api/identity/clients's answer.
type identityClientsBody struct {
	Addresses          outsideAddresses    `json:"addresses"`
	Certificate        string              `json:"certificate"`
	SigningCertificate string              `json:"signingCertificate"`
	Requirement        string              `json:"requirement"`
	Notes              []string            `json:"notes"`
	Catalog            []apps.SignInApp    `json:"catalog"`
	Outside            []outside.View      `json:"outside"`
	Reimport           []signingkey.Device `json:"reimport"`
}

// issuerDomain is the cluster's domain: the issuer's host less its first
// label (app.ci.internal is ci.internal).
func issuerDomain(issuer string) string {
	u, err := url.Parse(issuer)
	if err != nil {
		return ""
	}
	_, rest, ok := strings.Cut(u.Hostname(), ".")
	if !ok {
		return u.Hostname()
	}
	return rest
}

// GET /api/identity/clients
func (s *Server) handleIdentityClients(w http.ResponseWriter, r *http.Request) {
	if !s.outsideWired(w, r) {
		return
	}
	unread := func(cause string) {
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codeIdentityNotReady, msgOutsideUnread, slog.String("cause", cause))
	}
	ctx := r.Context()
	if s.appSSOIssuer == nil || s.signInApps == nil {
		unread("unwired")
		return
	}
	mode, err := s.modeReader.Get(ctx, setup.KeyMode)
	if err != nil {
		unread("mode")
		return
	}
	catalog, err := s.signInApps.All(ctx)
	if err != nil {
		unread("catalog")
		return
	}
	list, err := s.outsideApps.List(ctx)
	if err != nil {
		unread("store")
		return
	}
	reimport, err := s.reimports.Reimport(ctx)
	if err != nil {
		unread("keeper")
		return
	}
	if reimport == nil {
		reimport = []signingkey.Device{}
	}
	issuer := strings.TrimSuffix(s.appSSOIssuer.Issuer(), "/")
	writeJSON(w, http.StatusOK, identityClientsBody{
		Addresses: outsideAddresses{Issuer: issuer, Discovery: issuer + "/.well-known/openid-configuration",
			SAMLMetadata: issuer + "/protocol/saml/descriptor", SAMLSignIn: issuer + "/protocol/saml"},
		Certificate: "/mesh-ca.pem", SigningCertificate: "/api/identity/signing-key/certificate",
		Requirement: s.outsideApps.Requirement(setup.Mode(mode), issuerDomain(issuer)), Notes: s.outsideApps.Notes(),
		Catalog: catalog, Outside: list, Reimport: reimport,
	})
}

// GET /api/identity/signing-key/certificate
// The recorded signing key's certificate, as a PEM attachment; 409 while
// the active key isn't the recorded one.
func (s *Server) handleSigningCertificate(w http.ResponseWriter, r *http.Request) {
	if !s.outsideWired(w, r) {
		return
	}
	pem, err := s.signingCert.Certificate(r.Context())
	switch {
	case errors.Is(err, signingkey.ErrKeyNotRecorded):
		s.writeCodedError(w, r, http.StatusConflict, codeOutsideKeyChange, msgOutsideNotRecord, slog.String("cause", "not_recorded"))
		return
	case err != nil:
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codeIdentityNotReady, msgOutsideUnread, slog.String("cause", "keeper"))
		return
	}
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Type", "application/x-pem-file")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": "rasputin-signing.pem"}))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(pem) // the client gone mid-write leaves nothing to answer
}

// outsideBody is the add and edit body. The secret is copied into a
// secret.Value the check owns.
type outsideBody struct {
	Kind           *string  `json:"kind"`
	Protocol       *string  `json:"protocol"`
	Shape          string   `json:"shape"`
	Name           *string  `json:"name"`
	EntityID       string   `json:"entityId"`
	Client         string   `json:"client"`
	RedirectURIs   []string `json:"redirectUris"`
	PostLogoutURIs []string `json:"postLogoutRedirectUris"`
	ACS            []string `json:"acs"`
	RoleAttribute  string   `json:"roleAttribute"`
	Loopback       bool     `json:"loopback"`
	Scheme         string   `json:"scheme"`
	Secret         *string  `json:"secret"`
}

// decodeOutside decodes the body strictly, or answers 400 with a fixed
// cause: the decoder's own text can quote the body, which can hold a secret.
func (s *Server) decodeOutside(w http.ResponseWriter, r *http.Request) (outside.Input, bool) {
	var b outsideBody
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, outsideBodyLimit))
	dec.DisallowUnknownFields()
	cause := ""
	if err := dec.Decode(&b); err != nil {
		cause = bodyCause(err)
	} else if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		cause = "trailing"
	} else if b.Kind == nil || b.Protocol == nil || b.Name == nil {
		cause = "field_missing"
	}
	in := outside.Input{}
	if b.Secret != nil {
		in.Secret = secret.New([]byte(*b.Secret))
		*b.Secret = ""
	}
	if cause != "" {
		in.Secret.Destroy()
		s.writeCodedError(w, r, http.StatusBadRequest, codeInvalidRequest, msgOutsideBody, slog.String("cause", cause))
		return outside.Input{}, false
	}
	in.Kind, in.Protocol, in.Shape = *b.Kind, *b.Protocol, b.Shape
	in.Spec = outside.Spec{Name: *b.Name, EntityID: b.EntityID, Client: b.Client, RedirectURIs: b.RedirectURIs,
		PostLogoutURIs: b.PostLogoutURIs, ACS: b.ACS, RoleAttribute: b.RoleAttribute, Loopback: b.Loopback, Scheme: b.Scheme}
	return in, true
}

// writeOutsideRefusal answers what the check refused: 400 with the
// sentence and field, 404 for an unknown id, 503 for the secret store down
// or a read that failed. The record carries a fixed cause, never the body.
func (s *Server) writeOutsideRefusal(w http.ResponseWriter, r *http.Request, err error) {
	var ref *outside.Refusal
	switch {
	case errors.As(err, &ref):
		status := http.StatusBadRequest
		if ref.Code == outside.CodeNotFound {
			status = http.StatusNotFound
		}
		id := s.correlationID(r)
		logRefusal(r.Context(), s.log, id, r.Pattern, ref.Code, slog.String("cause", "refused"), slog.String("field", string(ref.Field)))
		writeJSON(w, status, map[string]string{"error": ref.Sentence, "code": ref.Code, "field": string(ref.Field), "correlationId": id})
	case errors.Is(err, outside.ErrStoreUnavailable):
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codeOutsideStoreDown, msgOutsideStoreDown, slog.String("cause", "secret_store"))
	default:
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codeIdentityNotReady, msgOutsideUnread, slog.String("cause", "store"))
	}
}

// submitOutside submits kind with pl and answers 202 {"job"}.
func (s *Server) submitOutside(w http.ResponseWriter, r *http.Request, kind string, pl *outside.Payload) {
	j, err := s.outsideApps.Submit(r.Context(), submitter(r), kind, pl)
	if err != nil {
		s.writeSubmitError(w, r, kind, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"job": j.ID})
}

// POST /api/identity/clients
// Body: outsideBody. Answers 202 {"job"}: identity.clients.add, whose
// output names the new client's id.
func (s *Server) handleOutsideAdd(w http.ResponseWriter, r *http.Request) {
	if !s.outsideWired(w, r) {
		return
	}
	in, ok := s.decodeOutside(w, r)
	if !ok {
		return
	}
	pl, err := s.outsideApps.CheckAdd(r.Context(), in)
	if err != nil {
		s.writeOutsideRefusal(w, r, err)
		return
	}
	s.submitOutside(w, r, outside.KindAdd, pl)
}

// PATCH /api/identity/clients/{id}
// Body: outsideBody, the whole settings; with no secret the stored one is
// kept. Answers 202 {"job"}: identity.clients.edit.
func (s *Server) handleOutsideEdit(w http.ResponseWriter, r *http.Request) {
	if !s.outsideWired(w, r) {
		return
	}
	in, ok := s.decodeOutside(w, r)
	if !ok {
		return
	}
	pl, err := s.outsideApps.CheckEdit(r.Context(), r.PathValue("id"), in)
	if err != nil {
		s.writeOutsideRefusal(w, r, err)
		return
	}
	s.submitOutside(w, r, outside.KindEdit, pl)
}

// DELETE /api/identity/clients/{id}
// Answers 202 {"job"}: identity.clients.remove.
func (s *Server) handleOutsideRemove(w http.ResponseWriter, r *http.Request) {
	if !s.outsideWired(w, r) {
		return
	}
	spec, err := s.outsideApps.CheckRemove(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeOutsideRefusal(w, r, err)
		return
	}
	j, err := s.outsideApps.SubmitRemove(r.Context(), submitter(r), spec)
	if err != nil {
		s.writeSubmitError(w, r, outside.KindRemove, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"job": j.ID})
}

// POST /api/identity/signing-key/reimported
// Body: {"clientId": "..."}. Answers 202 {"job"}:
// identity.acknowledge_reimport, whose step drops the device from the list
// and clears the alert with the list.
func (s *Server) handleReimported(w http.ResponseWriter, r *http.Request) {
	if !s.outsideWired(w, r) {
		return
	}
	var req signingkey.AcknowledgeSpec
	cause := decodeMe(w, r, &req, false)
	if cause == "" && (req.ClientID == "" || len(req.ClientID) > 1024) {
		cause = "field_missing"
	}
	if cause != "" {
		s.writeCodedError(w, r, http.StatusBadRequest, codeInvalidRequest, msgReimportBody, slog.String("cause", cause))
		return
	}
	j, err := s.runner.SubmitFor(r.Context(), submitter(r), signingkey.AcknowledgeKind, req, nil)
	if err != nil {
		s.writeSubmitError(w, r, signingkey.AcknowledgeKind, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"job": j.ID})
}
