package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/radius"
)

// RADIUS in the UI (geekdojo/geekdojo-brain#1047, Identity 9.6): the RADIUS
// tab's read, a person's network view for the Accounts drawer, and a
// person's own network view and certificate revocation for Profile and
// "Your account". None of them returns a stored shared secret or verifier.

const (
	msgRadiusUnread           = "RADIUS can't be read right now. Try again."
	msgNetworkAccountNotFound = "There's no such account."
	msgNetworkDeviceNotOwn    = "That Wi-Fi certificate isn't on your account."

	radiusReadNotWired = "unwired"
	radiusReadFailed   = "read"
	radiusBadAccountID = "account_id"
	radiusAccountGone  = "not_found"
	radiusBadDeviceID  = "device_id"
)

// RadiusStatus is the RADIUS tab's read (*radius.Status).
type RadiusStatus interface {
	Admin(ctx context.Context) (radius.AdminView, error)
}

// NetworkReads are the network views and the own revocation
// (*radius.Credentials).
type NetworkReads interface {
	Mine(ctx context.Context, p auth.Principal) (radius.SelfView, error)
	Person(ctx context.Context, id string) (radius.PersonView, error)
	RevokeOwn(ctx context.Context, p auth.Principal, deviceID string) (*jobs.Job, error)
}

// SetRadiusStatus installs the RADIUS tab's read; until then GET
// /api/radius answers 503.
func (s *Server) SetRadiusStatus(st RadiusStatus) { s.radiusStatus = st }

// SetNetworkReads installs the network views, under keycloak only; until
// then their three routes answer 503.
func (s *Server) SetNetworkReads(n NetworkReads) { s.netReads = n }

// radiusUnread answers 503 with the RADIUS read's sentence and cause.
func (s *Server) radiusUnread(w http.ResponseWriter, r *http.Request, cause string) {
	s.writeCodedError(w, r, http.StatusServiceUnavailable, codeIdentityNotReady, msgRadiusUnread, slog.String("cause", cause))
}

// netReadsReady answers 503 and reports false while the network views are
// not wired.
func (s *Server) netReadsReady(w http.ResponseWriter, r *http.Request) bool {
	if s.netReads == nil {
		s.radiusUnread(w, r, radiusReadNotWired)
		return false
	}
	return true
}

// radiusView is GET /api/radius's body: the read, with the control
// plane's LAN address and hardware address for the reservation nudge.
type radiusView struct {
	radius.AdminView
	ControlPlaneIP  string `json:"controlPlaneIp"`
	ControlPlaneMAC string `json:"controlPlaneMac"`
}

// GET /api/radius
// Answers 200 radiusView. The read is SQLite and RADIUS's own alert: a
// failure carries no account data, so its error is logged.
func (s *Server) handleRadius(w http.ResponseWriter, r *http.Request) {
	if s.radiusStatus == nil {
		s.radiusUnread(w, r, radiusReadNotWired)
		return
	}
	v, err := s.radiusStatus.Admin(r.Context())
	if err != nil {
		id := s.correlationID(r)
		s.log.LogAttrs(r.Context(), slog.LevelError, "api: the RADIUS state could not be read",
			slog.String("correlation_id", id), slog.String("err", err.Error()))
		s.radiusUnread(w, r, radiusReadFailed)
		return
	}
	out := radiusView{AdminView: v}
	if s.hostLANInfo != nil {
		out.ControlPlaneIP, out.ControlPlaneMAC = s.hostLANInfo()
	}
	writeJSON(w, http.StatusOK, out)
}

// GET /api/accounts/{id}/network
// Answers 200 radius.PersonView. An id not in an account id's form is
// refused before any identity read, as an unknown account is: 404. The
// identity error names the account in its path, so only a fixed cause is
// logged.
func (s *Server) handleAccountNetwork(w http.ResponseWriter, r *http.Request) {
	if !s.netReadsReady(w, r) {
		return
	}
	id := r.PathValue("id")
	if !radius.ValidAccountID(id) {
		s.writeCodedError(w, r, http.StatusNotFound, codeAccountNotFound, msgNetworkAccountNotFound, slog.String("cause", radiusBadAccountID))
		return
	}
	v, err := s.netReads.Person(r.Context(), id)
	switch {
	case errors.Is(err, radius.ErrAccountNotFound):
		s.writeCodedError(w, r, http.StatusNotFound, codeAccountNotFound, msgNetworkAccountNotFound, slog.String("cause", radiusAccountGone))
	case err != nil:
		s.radiusUnread(w, r, radiusReadFailed)
	default:
		writeJSON(w, http.StatusOK, v)
	}
}

// GET /api/me/network
// Answers 200 radius.SelfView: the caller's own, from their principal
// alone.
func (s *Server) handleMyNetwork(w http.ResponseWriter, r *http.Request) {
	if !s.netReadsReady(w, r) {
		return
	}
	p, _ := auth.PrincipalFrom(r.Context())
	v, err := s.netReads.Mine(r.Context(), p)
	if err != nil {
		s.radiusUnread(w, r, radiusReadFailed)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// DELETE /api/me/network/certificates/{id}
// Answers 202 {"job"}: accounts.revoke_device_certificate for one of the
// caller's own Wi-Fi certificates. The job names the caller's own account,
// so another person's device id removes nothing.
func (s *Server) handleRevokeMyCertificate(w http.ResponseWriter, r *http.Request) {
	if !s.netReadsReady(w, r) {
		return
	}
	device := r.PathValue("id")
	if !radius.ValidDeviceID(device) {
		s.writeCodedError(w, r, http.StatusBadRequest, codeInvalidRequest, msgNetworkDeviceNotOwn, slog.String("cause", radiusBadDeviceID))
		return
	}
	p, _ := auth.PrincipalFrom(r.Context())
	j, err := s.netReads.RevokeOwn(r.Context(), p, device)
	if err != nil {
		s.writeSubmitError(w, r, accounts.KindRevokeDeviceCertificate, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"job": j.ID})
}
