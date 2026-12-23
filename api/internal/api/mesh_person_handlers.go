package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh"
)

// A person's own private-network devices (geekdojo/geekdojo-brain#1036,
// Identity 8.2). The /api/me routes take no account id: the caller's
// principal is the account. The /api/accounts routes name one, under iam.
// mesh decides whose a device is and accounts.Requests who may remove it.

const (
	codeNotYourDevice    = "not_your_device"
	codeDeviceNotFound   = "device_not_found"
	codeMeshJoinsNotSet  = "mesh_signin_not_set_up"
	msgNotYourDevice     = "That device isn't on your account. Reload the page to see your devices."
	msgDeviceNotFound    = "That device isn't on this person's account. Reload the page to see their devices."
	msgMeshNotAnswering  = "The private network isn't answering right now. Try again in a moment."
	msgMeshJoinsNotSet   = "Adding devices by signing in isn't set up on this Rasputin."
	msgDevicesNotReady   = "The sign-in service isn't ready, so devices can't be shown or changed. Try again."
	msgInvalidDeviceBody = "The request body must be empty, or a JSON object with one optional string field, stateToken."
)

// PersonDevices reads a person's own devices and how to add one
// (*mesh.Service).
type PersonDevices interface {
	DevicesOf(ctx context.Context, sub string) ([]mesh.PersonDevice, error)
	ClientApp() (mesh.ClientApp, bool)
}

// DeviceRequester asks for a device's removal (*mesh.DeviceRequests).
type DeviceRequester interface {
	Request(ctx context.Context, p auth.Principal, accountID, deviceID, token string) (accounts.Answer, error)
}

// SetPersonDevices installs a person's own devices and their removal, under
// keycloak only; until then the routes answer 503 identity_not_ready.
func (s *Server) SetPersonDevices(d PersonDevices, r DeviceRequester) {
	s.personDevices, s.deviceRequests = d, r
}

// devicesReady answers 503 and reports false while the devices are not
// wired.
func (s *Server) devicesReady(w http.ResponseWriter, r *http.Request) bool {
	if s.personDevices == nil || s.deviceRequests == nil {
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codeIdentityNotReady, msgDevicesNotReady, slog.String("cause", "unwired"))
		return false
	}
	return true
}

// writeMeshNotAnswering answers a device list the coordinator did not give:
// 503 with a fixed cause and err's class on its record, never the upstream
// text and never an empty list.
func (s *Server) writeMeshNotAnswering(w http.ResponseWriter, r *http.Request, err error) {
	s.writeCodedError(w, r, http.StatusServiceUnavailable, codeMeshCoordinatorUnavailable, msgMeshNotAnswering,
		slog.String("cause", "list"), slog.String("error_class", coordinatorErrorClass(err)))
}

// coordinatorErrorClass is why the coordinator gave no list: what it answered,
// or meshErrorClass when it did not. Never err's text, which can carry the
// coordinator's answer or, when a new admin key could not be made, the output
// of the command that makes one.
func coordinatorErrorClass(err error) string {
	var he *mesh.HTTPError
	answered := errors.As(err, &he)
	switch {
	case errors.Is(err, mesh.ErrAdminKeyRejected), answered && he.Status == http.StatusUnauthorized:
		return "key_rejected"
	case answered:
		return "http_" + strconv.Itoa(he.Status)
	case errors.Is(err, mesh.ErrMeshNotReady):
		return "not_ready"
	case errors.Is(err, mesh.ErrMeshUnavailable):
		return "not_configured"
	}
	return meshErrorClass(err)
}

// writeDevices answers accountID's devices.
func (s *Server) writeDevices(w http.ResponseWriter, r *http.Request, accountID string) {
	if !s.devicesReady(w, r) {
		return
	}
	ds, err := s.personDevices.DevicesOf(r.Context(), accountID)
	if err != nil {
		s.writeMeshNotAnswering(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, append([]mesh.PersonDevice{}, ds...))
}

// GET /api/me/devices — the caller's own devices.
func (s *Server) handleMyDevices(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFrom(r.Context())
	s.writeDevices(w, r, p.Sub)
}

// GET /api/accounts/{id}/devices — one person's devices.
func (s *Server) handlePersonDevices(w http.ResponseWriter, r *http.Request) {
	s.writeDevices(w, r, r.PathValue("id"))
}

// removeDevice asks to remove accountID's device deviceID for the caller:
// 409 confirm_needed, then 202 {"job"}. A device that is missing and one
// that is someone else's are both refused, which writes the route's answer.
func (s *Server) removeDevice(w http.ResponseWriter, r *http.Request, accountID, deviceID string, refused func()) {
	if !s.devicesReady(w, r) {
		return
	}
	var req struct {
		StateToken string `json:"stateToken"`
	}
	if cause := decodeMe(w, r, &req, true); cause != "" {
		s.writeCodedError(w, r, http.StatusBadRequest, codeInvalidRequest, msgInvalidDeviceBody, slog.String("cause", cause))
		return
	}
	p, _ := auth.PrincipalFrom(r.Context())
	ans, err := s.deviceRequests.Request(r.Context(), p, accountID, deviceID, req.StateToken)
	switch {
	case errors.Is(err, mesh.ErrNotTheirDevice):
		refused()
	case errors.Is(err, mesh.ErrCoordinator):
		s.writeMeshNotAnswering(w, r, err)
	default:
		s.writeAccountAnswer(w, r, accounts.KindRemoveMeshDevice, msgInvalidDeviceBody, ans, err)
	}
}

// DELETE /api/me/devices/{id} {stateToken?} — remove the caller's own
// device.
func (s *Server) handleRemoveMyDevice(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFrom(r.Context())
	s.removeDevice(w, r, p.Sub, r.PathValue("id"), func() {
		s.writeCodedError(w, r, http.StatusForbidden, codeNotYourDevice, msgNotYourDevice,
			slog.String("event", "mesh.device_refused"), slog.String("sub", p.Sub))
	})
}

// DELETE /api/accounts/{id}/devices/{deviceId} {stateToken?} — remove one
// person's device.
func (s *Server) handleRemovePersonDevice(w http.ResponseWriter, r *http.Request) {
	s.removeDevice(w, r, r.PathValue("id"), r.PathValue("deviceId"), func() {
		s.writeCodedError(w, r, http.StatusNotFound, codeDeviceNotFound, msgDeviceNotFound)
	})
}

// GET /api/mesh/client — the app to install and how to join with it.
func (s *Server) handleMeshClient(w http.ResponseWriter, r *http.Request) {
	if !s.devicesReady(w, r) {
		return
	}
	app, ok := s.personDevices.ClientApp()
	if !ok {
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codeMeshJoinsNotSet, msgMeshJoinsNotSet, slog.String("cause", "no_signin"))
		return
	}
	writeJSON(w, http.StatusOK, app)
}
