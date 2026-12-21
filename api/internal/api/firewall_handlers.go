package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/firewall"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/oklog/ulid/v2"
)

// GET /api/firewall/intents
func (s *Server) handleListIntents(w http.ResponseWriter, r *http.Request) {
	intents, err := s.fw.ListIntents(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if intents == nil {
		intents = []*firewall.Intent{}
	}
	writeJSON(w, http.StatusOK, intents)
}

// POST /api/firewall/intents
// Body: { "kind": "port_forward", "name": "minecraft", "enabled": true, "spec": {...} }
func (s *Server) handleCreateIntent(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind    string          `json:"kind"`
		Name    string          `json:"name"`
		Enabled *bool           `json:"enabled"`
		Spec    json.RawMessage `json:"spec"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if req.Name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	if !proto.ValidFirewallIntentKind(proto.FirewallIntentKind(req.Kind)) {
		writeError(w, http.StatusBadRequest, "unsupported intent kind")
		return
	}
	if err := validateIntentSpec(req.Kind, req.Spec); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	now := time.Now().UTC()
	intent := &firewall.Intent{
		ID:        ulid.Make().String(),
		Kind:      req.Kind,
		Name:      req.Name,
		Enabled:   enabled,
		Spec:      req.Spec,
		CreatedAt: now,
		UpdatedAt: now,
	}
	// The service records the change and enforces the one-enabled-wan_config
	// rule (firewall-integration.md §13), recording each sibling it disables.
	if err := s.fwIntents.CreateIntent(r.Context(), firewall.Change{Actor: subOf(r)}, intent); err != nil {
		s.refuseIntentWrite(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, intent)
}

// PATCH /api/firewall/intents/{id}
// Body: optional fields { "name", "enabled", "spec" }.
func (s *Server) handleUpdateIntent(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	existing, err := s.fw.GetIntent(r.Context(), id)
	if err != nil {
		s.refuseIntentWrite(w, r, err)
		return
	}
	if existing == nil {
		s.refuseIntentWrite(w, r, firewall.ErrIntentNotFound)
		return
	}
	var req struct {
		Name    *string          `json:"name"`
		Enabled *bool            `json:"enabled"`
		Spec    *json.RawMessage `json:"spec"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if req.Name != nil {
		existing.Name = *req.Name
	}
	if req.Enabled != nil {
		existing.Enabled = *req.Enabled
	}
	if req.Spec != nil {
		if err := validateIntentSpecWithStored(existing.Kind, *req.Spec, existing.SecretSet); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		existing.Spec = *req.Spec
	}
	existing.UpdatedAt = time.Now().UTC()
	if err := s.fwIntents.UpdateIntent(r.Context(), firewall.Change{Actor: subOf(r)}, existing); err != nil {
		s.refuseIntentWrite(w, r, err)
		return
	}
	if proto.FirewallIntentKind(existing.Kind) == proto.IntentDNSForward {
		// The forward is CP-owned: an edit is put back to the control plane's
		// address by the dns_forward saga, now rather than on a timer (#431).
		s.submitDNSForward(r.Context(), "dns-forward-edited")
	}
	writeJSON(w, http.StatusOK, existing)
}

// DELETE /api/firewall/intents/{id}
func (s *Server) handleDeleteIntent(w http.ResponseWriter, r *http.Request) {
	prior, err := s.fwIntents.DeleteIntent(r.Context(), firewall.Change{Actor: subOf(r)}, r.PathValue("id"))
	if err != nil {
		s.refuseIntentWrite(w, r, err)
		return
	}
	// Deleting the CP-owned forward re-runs the saga that recreates it (#431).
	if proto.FirewallIntentKind(prior.Kind) == proto.IntentDNSForward {
		s.submitDNSForward(r.Context(), "dns-forward-deleted")
	}
	w.WriteHeader(http.StatusNoContent)
}

// The intent write refusals (geekdojo/geekdojo-brain#324).
const (
	// codeFirewallIntentNotFound: the intent a change names does not exist.
	codeFirewallIntentNotFound = "firewall_intent_not_found"
	msgFirewallIntentNotFound  = "That firewall rule no longer exists."
	// codeFirewallIntentUnavailable: the intent store failed the change.
	codeFirewallIntentUnavailable = "firewall_intent_unavailable"
	msgFirewallIntentUnavailable  = "Rasputin couldn't save this firewall change. Try again."
)

// refuseIntentWrite answers an intent change that failed: 503 when its history
// could not be recorded, so it was not made (AR §4.4); 404 when the intent is
// gone; 500 otherwise. The error goes to the log under the correlation id,
// never to the client.
func (s *Server) refuseIntentWrite(w http.ResponseWriter, r *http.Request, err error) {
	cause := slog.String("err", err.Error())
	switch {
	case errors.Is(err, firewall.ErrUnrecorded):
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codeAuditUnavailable, msgAuditWriteUnavailable, cause)
	case errors.Is(err, firewall.ErrIntentNotFound):
		s.writeCodedError(w, r, http.StatusNotFound, codeFirewallIntentNotFound, msgFirewallIntentNotFound, cause)
	default:
		s.writeCodedError(w, r, http.StatusInternalServerError, codeFirewallIntentUnavailable, msgFirewallIntentUnavailable, cause)
	}
}

// intentWriter is the firewall service's intent writes, each recorded
// (*firewall.Service).
type intentWriter interface {
	CreateIntent(ctx context.Context, ch firewall.Change, i *firewall.Intent) error
	UpdateIntent(ctx context.Context, ch firewall.Change, i *firewall.Intent) error
	DeleteIntent(ctx context.Context, ch firewall.Change, id string) (*firewall.Intent, error)
}

// firewallService is what the firewall routes need from the firewall's
// business service (*firewall.Service).
type firewallService interface {
	firewallState
	intentWriter
}

// firewallState is what the state route needs from the firewall's business
// service (*firewall.Service).
type firewallState interface {
	NodeStates(ctx context.Context, nodeIDs []string) ([]*firewall.NodeState, error)
}

// refuseFirewallState answers a state read that failed. The error goes to the
// log under the correlation id, never to the client.
func (s *Server) refuseFirewallState(w http.ResponseWriter, r *http.Request, err error) {
	s.writeCodedError(w, r, http.StatusInternalServerError, codeFirewallStateUnavailable,
		"the firewall state could not be read", slog.String("err", err.Error()))
}

// GET /api/firewall/state — returns the per-node state for every firewall
// node currently known to inventory (typically zero or one in v0). Drift and
// pending are the firewall service's to decide.
func (s *Server) handleGetFirewallState(w http.ResponseWriter, r *http.Request) {
	fws, err := s.inv.ListByRole(r.Context(), proto.RoleFirewall)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	ids := make([]string, 0, len(fws))
	for _, n := range fws {
		ids = append(ids, n.ID)
	}
	out, err := s.fwState.NodeStates(r.Context(), ids)
	if err != nil {
		s.refuseFirewallState(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// POST /api/firewall/apply — kicks off a firewall.apply job and returns it.
func (s *Server) handleApplyFirewall(w http.ResponseWriter, r *http.Request) {
	j, err := s.runner.SubmitFor(r.Context(), submitter(r), "firewall.apply", nil, nil)
	if err != nil {
		s.writeSubmitError(w, r, "firewall.apply", http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusAccepted, j)
}

// POST /api/firewall/reconcile — kicks off a firewall.reconcile job.
func (s *Server) handleReconcileFirewall(w http.ResponseWriter, r *http.Request) {
	j, err := s.runner.SubmitFor(r.Context(), submitter(r), "firewall.reconcile", nil, nil)
	if err != nil {
		s.writeSubmitError(w, r, "firewall.reconcile", http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusAccepted, j)
}

// validateIntentSpec checks a spec parses + is well-formed for the kind.
// Returns nil on success.
func validateIntentSpec(kind string, raw json.RawMessage) error {
	return validateIntentSpecWithStored(kind, raw, false)
}

// validateIntentSpecWithStored is validateIntentSpec for an update, where
// secretStored says the intent already has a write-only secret. A PPPoE spec
// with no secret is then valid: the secret is never returned to the form, so
// an edit that does not re-type it keeps the stored one.
func validateIntentSpecWithStored(kind string, raw json.RawMessage, secretStored bool) error {
	switch proto.FirewallIntentKind(kind) {
	case proto.IntentPortForward:
		var spec proto.PortForwardSpec
		if err := json.Unmarshal(raw, &spec); err != nil {
			return errors.New("invalid port_forward spec: " + err.Error())
		}
		if spec.WanPort < 1 || spec.WanPort > 65535 {
			return errors.New("wanPort must be 1-65535")
		}
		if spec.LanPort < 1 || spec.LanPort > 65535 {
			return errors.New("lanPort must be 1-65535")
		}
		if spec.LanHost == "" {
			return errors.New("lanHost is required")
		}
		if spec.Protocol == "" {
			spec.Protocol = proto.ProtoTCP
		}
		switch spec.Protocol {
		case proto.ProtoTCP, proto.ProtoUDP, proto.ProtoTCPUDP:
		default:
			return errors.New("protocol must be tcp, udp, or tcpudp")
		}
		return nil
	case proto.IntentWANConfig:
		var spec proto.WANConfigSpec
		if err := json.Unmarshal(raw, &spec); err != nil {
			return errors.New("invalid wan_config spec: " + err.Error())
		}
		return validateWANConfigSpec(spec, secretStored)
	case proto.IntentFirewallRule:
		var spec proto.FirewallRuleSpec
		if err := json.Unmarshal(raw, &spec); err != nil {
			return errors.New("invalid firewall_rule spec: " + err.Error())
		}
		if spec.Src == "" {
			return errors.New("src zone is required")
		}
		switch spec.Target {
		case proto.RuleTargetAccept, proto.RuleTargetReject, proto.RuleTargetDrop:
		case "":
			return errors.New("target is required")
		default:
			return errors.New("target must be accept, reject, or drop")
		}
		switch spec.Proto {
		case "", proto.RuleProtoAny, proto.RuleProtoTCP, proto.RuleProtoUDP, proto.RuleProtoTCPUDP, proto.RuleProtoICMP, proto.RuleProtoIGMP:
		default:
			return errors.New("proto must be any, tcp, udp, tcpudp, icmp, or igmp")
		}
		if err := validateIPOrCIDR("srcIp", spec.SrcIP); err != nil {
			return err
		}
		if err := validateIPOrCIDR("destIp", spec.DestIP); err != nil {
			return err
		}
		if err := validatePortOrRange("srcPort", spec.SrcPort); err != nil {
			return err
		}
		if err := validatePortOrRange("destPort", spec.DestPort); err != nil {
			return err
		}
		return nil
	}
	return errors.New("unsupported intent kind")
}

// validateWANConfigSpec enforces the protocol-specific required-fields
// contract documented on proto.WANConfigSpec. Fields outside the active
// protocol are silently accepted (they're saved as-is) — the compiler only
// emits the ones it cares about for the chosen Proto, so leaving extras
// lets users keep dormant ISP-A settings around while ISP-B is active.
func validateWANConfigSpec(spec proto.WANConfigSpec, secretStored bool) error {
	switch spec.Proto {
	case proto.WANProtoDHCP:
		// Hostname is optional; no validation required beyond that.
	case proto.WANProtoStatic:
		if spec.IP == "" {
			return errors.New("static proto: ip is required (CIDR form, e.g. 203.0.113.5/24)")
		}
		if err := validateIPOrCIDR("ip", spec.IP); err != nil {
			return err
		}
		if spec.Gateway == "" {
			return errors.New("static proto: gateway is required")
		}
		if err := validateIPOrCIDR("gateway", spec.Gateway); err != nil {
			return err
		}
		for i, d := range spec.DNS {
			if err := validateIPOrCIDR("dns["+strconv.Itoa(i)+"]", d); err != nil {
				return err
			}
		}
	case proto.WANProtoPppoe:
		if spec.Username == "" {
			return errors.New("pppoe proto: username is required")
		}
		if spec.Secret == "" && !secretStored {
			return errors.New("pppoe proto: secret is required")
		}
	case "":
		return errors.New("proto is required (dhcp, static, or pppoe)")
	default:
		return errors.New("proto must be dhcp, static, or pppoe")
	}
	return nil
}

// validateIPOrCIDR accepts either a bare address ("10.0.0.5") or a prefix
// ("10.0.0.0/24"). Empty input is a no-op (the field is optional).
func validateIPOrCIDR(field, v string) error {
	if v == "" {
		return nil
	}
	if _, err := netip.ParsePrefix(v); err == nil {
		return nil
	}
	if _, err := netip.ParseAddr(v); err == nil {
		return nil
	}
	return errors.New(field + " must be a valid IP or CIDR")
}

// validatePortOrRange accepts either a single port ("443") or an inclusive
// range ("8000-8100"). Empty input is a no-op.
func validatePortOrRange(field, v string) error {
	if v == "" {
		return nil
	}
	parse := func(s string) (int, error) {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 65535 {
			return 0, errors.New(field + " must be 1-65535")
		}
		return n, nil
	}
	if i := strings.IndexByte(v, '-'); i >= 0 {
		lo, err := parse(v[:i])
		if err != nil {
			return err
		}
		hi, err := parse(v[i+1:])
		if err != nil {
			return err
		}
		if hi < lo {
			return errors.New(field + " range must have low ≤ high")
		}
		return nil
	}
	_, err := parse(v)
	return err
}

// errNoRowsSentinel keeps the api package free of a direct database/sql
// dependency in the handler layer; we compare error strings as fallback.
var errNoRowsSentinel = errors.New("sql: no rows in result set")
