package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	"github.com/geekdojo/rasputin-control-plane/api/internal/radius"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// The RADIUS bridge's routes on the node listener (radius.md §5.1): the
// FreeRADIUS sidecar's rlm_rest asks the api for each decision.
const (
	radiusPasswordPattern    = "POST /radius/v1/password"
	radiusCertificatePattern = "POST /radius/v1/certificate"
	radiusAccountingPattern  = "POST /radius/v1/accounting"
)

// The bridge's typed error codes. FreeRADIUS reads only the status; the
// code and correlation id are for the log.
const (
	// codeRadiusUnconfigured: no RADIUS decider is wired (the identity
	// service is off).
	codeRadiusUnconfigured = "radius_unconfigured"
	// codeRadiusRequestInvalid: the request is not one the RADIUS server
	// sends: a missing or malformed field, header or body.
	codeRadiusRequestInvalid = "radius_request_invalid"
	// codeRadiusNotSelf: the radius key is not the control plane's own.
	codeRadiusNotSelf = "radius_not_self"
	// codeRadiusBusy: the decider's concurrent-check cap is full, or the
	// account's check is already in flight.
	codeRadiusBusy = "radius_busy"
	// codeRadiusUnavailable: a dependency failed, so no decision was made.
	codeRadiusUnavailable = "radius_unavailable"
)

// radiusMaxBody is the largest request body a bridge route reads. A RADIUS
// request's fields are short; anything longer is not one.
const radiusMaxBody = 4096

// RadiusBridge is the RADIUS decider the routes ask (radius.Decider).
type RadiusBridge interface {
	DecidePassword(ctx context.Context, c radius.Caller, req radius.PasswordRequest) radius.Decision
	DecideCertificate(ctx context.Context, c radius.Caller, req radius.CertificateRequest) radius.Decision
	Account(ctx context.Context, c radius.Caller, req radius.AccountingRequest) radius.Decision
}

// radiusRequest is the start every bridge route shares: one correlation id
// for the request, carried in its context so a coded error reuses it; the
// caller's radius key; a decider; and the form, read from a body of at
// most radiusMaxBody bytes. ok false means the answer is written.
func (s *Server) radiusRequest(w http.ResponseWriter, r *http.Request) (*http.Request, radius.Caller, url.Values, bool) {
	id := s.newCorrelationID()
	r = r.WithContext(audit.WithRequest(r.Context(), audit.Request{Ref: id}))
	nodeID, ok := s.authenticateNode(w, r, "radius", proto.NodeKeyRadius)
	if !ok {
		return r, radius.Caller{}, nil, false
	}
	if s.radius == nil {
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codeRadiusUnconfigured, "radius: the RADIUS bridge is not configured")
		return r, radius.Caller{}, nil, false
	}
	r.Body = http.MaxBytesReader(w, r.Body, radiusMaxBody)
	if err := r.ParseForm(); err != nil {
		s.radiusInvalid(w, r, "the request body is not a form of at most 4096 bytes")
		return r, radius.Caller{}, nil, false
	}
	return r, radius.Caller{NodeID: nodeID, CorrelationID: id}, r.PostForm, true
}

// radiusInvalid is a malformed request: 400, coded, which FreeRADIUS takes
// as silence, never as a refusal.
func (s *Server) radiusInvalid(w http.ResponseWriter, r *http.Request, cause string) {
	s.writeCodedError(w, r, http.StatusBadRequest, codeRadiusRequestInvalid, "radius: the request is malformed",
		slog.String("cause", cause))
}

// formField is the form's one value for name. A field that is missing or
// given twice is not.
func formField(form url.Values, name string) (string, bool) {
	v := form[name]
	if len(v) != 1 {
		return "", false
	}
	return v[0], true
}

// radiusDevice is the form's device id, which must be a valid one.
func radiusDevice(form url.Values) (string, bool) {
	d, ok := formField(form, "device")
	return d, ok && radius.ValidDeviceID(d)
}

// basicCredentials parses an Authorization: Basic header by hand, so the
// password goes from the decoded bytes into a secret.Value and is never a Go
// string. The username is not secret. ok false is a header that is missing
// or malformed.
func basicCredentials(r *http.Request) (string, secret.Value, bool) {
	h := r.Header.Get("Authorization")
	enc, found := strings.CutPrefix(h, "Basic ")
	if !found {
		return "", secret.Value{}, false
	}
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return "", secret.Value{}, false
	}
	defer clear(raw)
	i := bytes.IndexByte(raw, ':')
	if i < 0 {
		return "", secret.Value{}, false
	}
	return string(raw[:i]), secret.New(raw[i+1:]), true
}

// handleRadiusPassword is POST /radius/v1/password: a PAP login at gear, or
// an EAP-TTLS inner login (inner=1). The password travels only in the Basic
// header.
func (s *Server) handleRadiusPassword(w http.ResponseWriter, r *http.Request) {
	r, caller, form, ok := s.radiusRequest(w, r)
	if !ok {
		return
	}
	device, ok := radiusDevice(form)
	if !ok {
		s.radiusInvalid(w, r, "no valid device id")
		return
	}
	inner := false
	if v, given := form["inner"]; given {
		if len(v) != 1 || v[0] != "1" {
			s.radiusInvalid(w, r, "inner is not 1")
			return
		}
		inner = true
	}
	name, password, ok := basicCredentials(r)
	if !ok {
		s.radiusInvalid(w, r, "no well-formed Basic credentials")
		return
	}
	defer password.Destroy()
	// An invalid username is not a malformed request: it is refused like any
	// other, with the same answer and the same cost (F-1043-16).
	username, _ := radius.ParseUsername(name)
	d := s.radius.DecidePassword(r.Context(), caller, radius.PasswordRequest{
		Device: device, Inner: inner, Username: username, Password: password,
	})
	s.writeRadiusDecision(w, r, caller, device, d)
}

// handleRadiusCertificate is POST /radius/v1/certificate: an EAP-TLS login
// by a device certificate.
func (s *Server) handleRadiusCertificate(w http.ResponseWriter, r *http.Request) {
	r, caller, form, ok := s.radiusRequest(w, r)
	if !ok {
		return
	}
	device, ok := radiusDevice(form)
	if !ok {
		s.radiusInvalid(w, r, "no valid device id")
		return
	}
	serialHex, ok := formField(form, "serial")
	if !ok {
		s.radiusInvalid(w, r, "no serial")
		return
	}
	serial, err := radius.ParseSerial(serialHex)
	if err != nil {
		s.radiusInvalid(w, r, "the serial is not hex")
		return
	}
	cn, ok := formField(form, "cn")
	if !ok || cn == "" {
		s.radiusInvalid(w, r, "no common name")
		return
	}
	name, refusal := radius.ParseCertCN(cn)
	d := s.radius.DecideCertificate(r.Context(), caller, radius.CertificateRequest{
		Device: device, Name: name, NameRefusal: refusal, Serial: serial,
	})
	s.writeRadiusDecision(w, r, caller, device, d)
}

// handleRadiusAccounting is POST /radius/v1/accounting, answered 204. Its
// session fields are read by radius.ParseAccounting, which never refuses:
// a field it can't use records nothing (geekdojo/geekdojo-brain#1046).
func (s *Server) handleRadiusAccounting(w http.ResponseWriter, r *http.Request) {
	r, caller, form, ok := s.radiusRequest(w, r)
	if !ok {
		return
	}
	device, ok := radiusDevice(form)
	if !ok {
		s.radiusInvalid(w, r, "no valid device id")
		return
	}
	d := s.radius.Account(r.Context(), caller, radius.ParseAccounting(device, form.Get))
	s.writeRadiusDecision(w, r, caller, device, d)
}

// writeRadiusDecision logs the decision's one INFO record and writes its
// answer: an accept is 200 with the attributes (204 for accounting), every
// refusal the same empty 401, and busy or unavailable a coded 503, which
// FreeRADIUS takes as silence. The record never holds the username, the
// password, the common name or the body.
func (s *Server) writeRadiusDecision(w http.ResponseWriter, r *http.Request, caller radius.Caller, device string, d radius.Decision) {
	s.log.LogAttrs(r.Context(), slog.LevelInfo, "radius bridge",
		slog.String("correlation_id", audit.OneLine(caller.CorrelationID)), slog.String("route", r.Pattern),
		slog.String("outcome", d.Outcome.String()), slog.String("reason", audit.OneLine(d.Reason)),
		slog.String("device_id", audit.OneLine(device)), slog.String("account_id", audit.OneLine(d.AccountID)))
	switch d.Outcome {
	case radius.OutcomeAccept:
		if r.Pattern == radiusAccountingPattern {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(radius.EncodeAnswer(d))
	case radius.OutcomeRefuse:
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusUnauthorized)
	case radius.OutcomeForbidden:
		s.writeCodedError(w, r, http.StatusForbidden, codeRadiusNotSelf, "radius: only the control plane's own RADIUS server may ask")
	case radius.OutcomeBusy:
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codeRadiusBusy, "radius: too many decisions in flight")
	default:
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codeRadiusUnavailable, "radius: a decision could not be made")
	}
}
