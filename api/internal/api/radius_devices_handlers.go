package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/radius"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// The RADIUS device registry's writes (geekdojo/geekdojo-brain#1045,
// Identity 9.4): an administrator adds and edits a network device. A route
// holds the shared secret beside the job, so the secret is never in a spec,
// an output or a step record; the remove takes no secret and goes through
// POST /api/jobs as radius.device_remove.

const (
	codeRadiusDeviceNotFound = radius.CodeDeviceNotFound

	msgRadiusDeviceBody = "The request body must be a JSON object with fields name, address, uses, transport and, " +
		"for a udp device, secret, and be no larger than 2 KiB."
	msgRadiusSecretCheckDown = "Rasputin can't check shared secrets right now, so the device wasn't saved."
	msgRadiusDevicesNotReady = "RADIUS devices can't be saved right now. Try again."

	radiusDevicesNotWired  = "unwired"
	radiusDevicesDenyList  = "deny_list"
	radiusDevicesCheckDown = "check_unavailable"
	radiusDevicesRefused   = "refused"
)

// RadiusDevices decides an administrator's device writes and submits their
// jobs (*radius.Registry).
type RadiusDevices interface {
	// CheckAdd and CheckEdit decide a request and, allowed, return the
	// payload, which then owns the request's secret; refused, the caller
	// destroys the input.
	CheckAdd(ctx context.Context, p auth.Principal, in radius.DeviceInput) (*radius.DevicePayload, error)
	CheckEdit(ctx context.Context, p auth.Principal, id string, in radius.DeviceInput) (*radius.DevicePayload, error)
	// Submit submits kind with the payload's value held beside the job.
	Submit(ctx context.Context, p auth.Principal, kind string, pl *radius.DevicePayload) (*jobs.Job, error)
	TakeDownload(jobID, sub string, session auth.SessionRef) (radius.DeviceFile, bool)
}

// SetRadiusDevices installs the device registry; until then its routes
// answer 503.
func (s *Server) SetRadiusDevices(d RadiusDevices) { s.radiusDevices = d }

// radiusDeviceBody is the add and edit body.
type radiusDeviceBody struct {
	Name    *string `json:"name"`
	Address *string `json:"address"`
	Uses    *struct {
		Gear   bool `json:"gear"`
		Access bool `json:"access"`
	} `json:"uses"`
	Transport *string `json:"transport"`
	Profile   map[string][]struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"profile"`
	// DisconnectPort is 0 for off; absent, the default 3799.
	DisconnectPort *int    `json:"disconnectPort"`
	Secret         *string `json:"secret"`
	ImportPassword *string `json:"importPassword"`
}

// input is the body as the registry takes it. The values are copied into
// secret.Values the caller owns.
func (b radiusDeviceBody) input() radius.DeviceInput {
	in := radius.DeviceInput{Name: *b.Name, Address: *b.Address, Transport: *b.Transport, DisconnectPort: b.DisconnectPort,
		Uses: radius.Uses{Gear: b.Uses.Gear, Access: b.Uses.Access}}
	if len(b.Profile) > 0 {
		in.Profile = map[string][]radius.Attr{}
		for lvl, attrs := range b.Profile {
			for _, a := range attrs {
				in.Profile[lvl] = append(in.Profile[lvl], radius.Attr{Name: a.Name, Value: a.Value})
			}
		}
	}
	if b.Secret != nil {
		in.Secret = secret.New([]byte(*b.Secret))
	}
	if b.ImportPassword != nil {
		in.ImportPassword = secret.New([]byte(*b.ImportPassword))
	}
	return in
}

// radiusDevicesReady answers 503 and reports false while the registry is
// not wired.
func (s *Server) radiusDevicesReady(w http.ResponseWriter, r *http.Request) bool {
	if s.radiusDevices == nil {
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codeIdentityNotReady, msgRadiusDevicesNotReady,
			slog.String("cause", radiusDevicesNotWired))
		return false
	}
	return true
}

// decodeRadiusDevice decodes the body, or answers 400 with a fixed cause:
// the decoder's own text can quote the body, which holds a secret.
func (s *Server) decodeRadiusDevice(w http.ResponseWriter, r *http.Request) (radius.DeviceInput, bool) {
	var b radiusDeviceBody
	cause := decodeMe(w, r, &b, false)
	if cause == "" && (b.Name == nil || b.Address == nil || b.Uses == nil || b.Transport == nil) {
		cause = "field_missing"
	}
	if cause != "" {
		s.writeCodedError(w, r, http.StatusBadRequest, codeInvalidRequest, msgRadiusDeviceBody, slog.String("cause", cause))
		return radius.DeviceInput{}, false
	}
	return b.input(), true
}

// writeRadiusDeviceRefusal answers a request the registry refused: 400
// with the sentence, 404 for an unknown device, 503 when the deny list or a
// read the check needed is unavailable. The record carries a fixed cause,
// never the body.
func (s *Server) writeRadiusDeviceRefusal(w http.ResponseWriter, r *http.Request, err error) {
	var refused *radius.Refused
	switch {
	case errors.As(err, &refused):
		status := http.StatusBadRequest
		if refused.Code == codeRadiusDeviceNotFound {
			status = http.StatusNotFound
		}
		s.writeCodedError(w, r, status, refused.Code, refused.Sentence, slog.String("cause", radiusDevicesRefused))
	case errors.Is(err, radius.ErrDenyListUnreadable):
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codePasswordCheckUnavailable, msgRadiusSecretCheckDown,
			slog.String("cause", radiusDevicesDenyList))
	default:
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codeIdentityNotReady, msgRadiusDevicesNotReady,
			slog.String("cause", radiusDevicesCheckDown))
	}
}

// submitRadiusDevice submits kind with pl and answers 202 {"job"}.
func (s *Server) submitRadiusDevice(w http.ResponseWriter, r *http.Request, p auth.Principal, kind string, pl *radius.DevicePayload) {
	j, err := s.radiusDevices.Submit(r.Context(), p, kind, pl)
	if err != nil {
		s.writeSubmitError(w, r, kind, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"job": j.ID})
}

// POST /api/radius/devices
// Body: radiusDeviceBody. Answers 202 {"job"}: radius.device_add, whose
// output names the new device's id.
func (s *Server) handleRadiusDeviceAdd(w http.ResponseWriter, r *http.Request) {
	if !s.radiusDevicesReady(w, r) {
		return
	}
	in, ok := s.decodeRadiusDevice(w, r)
	if !ok {
		return
	}
	p, _ := auth.PrincipalFrom(r.Context())
	pl, err := s.radiusDevices.CheckAdd(r.Context(), p, in)
	if err != nil {
		in.Destroy()
		s.writeRadiusDeviceRefusal(w, r, err)
		return
	}
	s.submitRadiusDevice(w, r, p, radius.KindDeviceAdd, pl)
}

// POST /api/radius/devices/{id}
// Body: radiusDeviceBody, every field but the secret required; with no
// secret the stored one is kept. Answers 202 {"job"}: radius.device_edit.
func (s *Server) handleRadiusDeviceEdit(w http.ResponseWriter, r *http.Request) {
	if !s.radiusDevicesReady(w, r) {
		return
	}
	in, ok := s.decodeRadiusDevice(w, r)
	if !ok {
		return
	}
	p, _ := auth.PrincipalFrom(r.Context())
	pl, err := s.radiusDevices.CheckEdit(r.Context(), p, r.PathValue("id"), in)
	if err != nil {
		in.Destroy()
		s.writeRadiusDeviceRefusal(w, r, err)
		return
	}
	s.submitRadiusDevice(w, r, p, radius.KindDeviceEdit, pl)
}
