package api

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"log/slog"
	"net/http"

	"github.com/geekdojo/rasputin-control-plane/api/internal/firewall"
	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh"
	"github.com/geekdojo/rasputin-control-plane/api/internal/setup"
)

// GET /api/setup/state — **unauthenticated** so the wizard can drive the
// very first passkey registration. Doesn't leak anything sensitive: just
// the operator-chosen install name + boolean step state. The trust-pem
// path isn't exposed either.
func (s *Server) handleSetupState(w http.ResponseWriter, r *http.Request) {
	state, err := s.setup.GetState(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, state)
}

// POST /api/setup/install-name
// Body: { "name": "rasputin-home" }
// Authenticated. Idempotent — operators can rename later from the wizard.
func (s *Server) handleSetupInstallName(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if err := s.setup.SetInstallName(r.Context(), req.Name); err != nil {
		if errors.Is(err, setup.ErrInstallNameEmpty) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	state, _ := s.setup.GetState(r.Context())
	writeJSON(w, http.StatusOK, state)
}

// POST /api/setup/mode
// Body: { "mode": "router" | "lan_peer" | "sub_segment" }
// Authenticated. Persists the deployment topology. 400 on an unknown value;
// 412 when a firewall-running mode is picked but no firewall node exists yet.
func (s *Server) handleSetupMode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode string `json:"mode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if err := s.setup.SetMode(r.Context(), req.Mode); err != nil {
		switch {
		case errors.Is(err, setup.ErrInvalidMode):
			writeError(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, setup.ErrModeNeedsFirewallNode):
			writeError(w, http.StatusPreconditionFailed, err.Error())
		default:
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	state, _ := s.setup.GetState(r.Context())
	// Push the box's active/idle state to match the mode: LAN-peer idles the
	// firewall box (DHCP off so it can't clash with the operator's router);
	// router/sub-segment activate it. Best-effort — a mode write must not fail
	// because the firewall node is momentarily unreachable; the job surfaces
	// its own errors in the Tasks panel. Only submitted when a firewall node
	// exists (the SetActive workflow needs exactly one).
	if state != nil && state.FirewallCapable {
		spec := firewall.SetActiveSpec{Active: state.Mode != setup.ModeLANPeer}
		if _, err := s.runner.Submit(r.Context(), "firewall.set_active", spec, "setup-mode-change"); err != nil {
			log.Printf("setup: submit firewall.set_active after mode change: %v", err)
		}
	}
	// The mode decides whether the firewall's cluster-domain forward should
	// exist at all (firewall.DNSForwardWorkflow's Managed gate), so a mode change
	// is one of the facts that re-runs it. There is no timer behind it (#431).
	s.submitDNSForward(r.Context(), "setup-mode-change")
	writeJSON(w, http.StatusOK, state)
}

// submitDNSForward queues firewall.dns_forward, best-effort: the caller's own
// write has already succeeded and must not fail over this. The saga decides
// whether anything needs doing, so an unneeded run is a no-op.
func (s *Server) submitDNSForward(ctx context.Context, createdBy string) {
	if s.runner == nil {
		return
	}
	if _, err := s.runner.Submit(ctx, "firewall.dns_forward", nil, createdBy); err != nil {
		log.Printf("api: submit firewall.dns_forward (%s): %v", createdBy, err)
	}
}

// POST /api/setup/mesh
// Body: none. Kicks off mesh.enroll_node for this api's self node.
// Authenticated. Refuses if RASPUTIN_SELF_NODE_ID isn't configured —
// without it we can't address the agent at all.
func (s *Server) handleSetupMesh(w http.ResponseWriter, r *http.Request) {
	selfID := s.setup.SelfNodeID()
	if selfID == "" {
		writeError(w, http.StatusPreconditionFailed,
			"RASPUTIN_SELF_NODE_ID is not configured on the api process; cannot enroll without it")
		return
	}
	j, err := s.runner.SubmitFor(r.Context(), submitter(r), "mesh.enroll_node", mesh.EnrollSpec{NodeID: selfID}, nil)
	if err != nil {
		s.writeSubmitError(w, r, "mesh.enroll_node", http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusAccepted, j)
}

// POST /api/setup/complete — marks the wizard finished. Returns 412 if a
// required step isn't satisfied.
func (s *Server) handleSetupComplete(w http.ResponseWriter, r *http.Request) {
	state, err := s.setup.GetState(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, st := range state.Steps {
		if st.Required && !st.Done {
			writeError(w, http.StatusPreconditionFailed,
				"required step not complete: "+st.Title)
			return
		}
	}
	if err := s.setup.MarkCompleted(r.Context()); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	state, _ = s.setup.GetState(r.Context())
	writeJSON(w, http.StatusOK, state)
}

// The install-report endpoint's code and sentences
// (geekdojo/geekdojo-brain#1209). codeInvalidRequest is shared.
const (
	codeInstallReportUnavailable = "install_report_unavailable"
	msgInstallReportInvalid      = "Rasputin didn't recognise that answer. Choose an option from the list, or none."
	msgInstallReportUnavailable  = "Rasputin couldn't save your choice. Try again."
)

// POST /api/setup/install-report
// Body: { "choice": "report" | "skip", "source": "<slug>" | "" }
// Records the administrator's answer to the first-install report prompt
// (geekdojo/geekdojo-brain#1209), once per cluster: the first answer wins,
// and a repeat or a lost race answers 200 with installReportPending false.
// It only records the choice. The console opens the report page itself, and
// nothing here makes an outbound request.
func (s *Server) handleSetupInstallReport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Choice string `json:"choice"`
		Source string `json:"source"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeCodedError(w, r, http.StatusBadRequest, codeInvalidRequest, msgInstallReportInvalid,
			slog.String("cause", err.Error()))
		return
	}
	d, err := setup.ParseInstallReportDecision(req.Choice, req.Source)
	if err != nil {
		s.writeCodedError(w, r, http.StatusBadRequest, codeInvalidRequest, msgInstallReportInvalid,
			slog.String("cause", err.Error()))
		return
	}
	recorded, err := s.setup.DecideInstallReport(r.Context(), submitter(r), d)
	switch {
	case errors.Is(err, setup.ErrInstallReportNotPermitted):
		s.writeCodedError(w, r, http.StatusForbidden, codeRouteNotPermitted, codeRouteNotPermittedMsg)
		return
	case err != nil:
		s.writeCodedError(w, r, http.StatusInternalServerError, codeInstallReportUnavailable, msgInstallReportUnavailable,
			slog.String("cause", err.Error()))
		return
	}
	if recorded {
		s.log.LogAttrs(r.Context(), slog.LevelInfo, "setup.install_report.decided",
			slog.String("choice", string(d.Choice())),
			slog.String("source", string(d.Source())),
			slog.String("correlation_id", s.correlationID(r)))
	}
	state, err := s.setup.GetState(r.Context())
	if err != nil {
		s.writeCodedError(w, r, http.StatusInternalServerError, codeInstallReportUnavailable, msgInstallReportUnavailable,
			slog.String("cause", err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, state)
}
