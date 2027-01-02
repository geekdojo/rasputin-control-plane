package bmc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerpools"
	"github.com/geekdojo/rasputin-control-plane/api/internal/setup"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// ConfigureSpec is the spec body for a bmc.configure job
// (bmc-settings.md §4). Kind ""/"none" deconfigures — hard off.
type ConfigureSpec struct {
	Kind       string          `json:"kind"`
	HostNodeID string          `json:"hostNodeId,omitempty"`
	Config     json.RawMessage `json:"config,omitempty"`
	ConfigHash string          `json:"configHash,omitempty"`
}

// Fingerprinter computes a keyed fingerprint (credmac.Key does).
type Fingerprinter interface {
	Sum(purpose string, parts ...[]byte) string
}

// ConfigHash fingerprints a selection under mac; the agent echoes and
// advertises it opaquely, and the registration reconcile compares it. cred is
// any write-only credential that rides outside the config blob (the bitscope
// unlock, the turingpi password) — folding it in means rotating the credential
// triggers a re-push. The fingerprint is keyed (geekdojo/geekdojo-brain#827),
// so the copy in the job spec, the step log and inventory is fit to be there.
//
// A host still advertising the previous release's unkeyed hash differs from
// this, so it is re-pushed once after an upgrade and then advertises the keyed
// one.
func ConfigHash(mac Fingerprinter, kind string, config json.RawMessage, cred secret.Value) string {
	return mac.Sum("bmc.config", []byte(kind), config, cred.Reveal())
}

// RunningPowerJobsFn reports whether any bmc.power job is currently
// running — the configure validate step refuses to yank the bus out
// from under an in-flight hardware op.
type RunningPowerJobsFn func(ctx context.Context) (bool, error)

// ConfigureWorkflow delivers the operator's BMC selection to the host
// agent and records it in settings. When the host moves, the old host goes
// on the former-host list at record and is sent the off last
// (switch_off_old_host); it stays barred from runner pools until it
// acknowledges (geekdojo/geekdojo-brain#1233, F-1233-73). The settings write happens in the
// record step — after a successful push — so config state and the job
// audit trail can't diverge (a failed push leaves settings untouched).
//
// holds are the runner-pool holds (geekdojo/geekdojo-brain#1229): validate
// holds the new host so no runner pool reserves it while it becomes the BMC
// host, stop_ci_job ends a CI job running on it before anything is pushed,
// and the hold ends with the job. Nil holds nothing. log takes the stop
// step's events; nil discards them.
func ConfigureWorkflow(svc *Service, inv *inventory.Store, st *setup.Store, sessions *SessionManager, powerRunning RunningPowerJobsFn, holds PoolHolds, log *slog.Logger) jobs.Workflow {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return jobs.Workflow{
		Kind: "bmc.configure",
		Steps: []jobs.WorkflowStep{
			{Name: "validate", Timeout: 3 * time.Second, Do: configureValidate(inv, st, sessions, powerRunning, holds, log)},
			{Name: "stop_ci_job", Timeout: stopCIJobTimeout, Do: configureStopCIJob(holds, log)},
			{Name: "push", Timeout: 15 * time.Second, Do: configurePush(st, holds, log)},
			{Name: "record", Timeout: 3 * time.Second, Do: configureRecord(st)},
			{Name: "switch_off_old_host", Timeout: 2 * switchOffTimeout, Do: configureSwitchOffOldHost(st, log)},
		},
		OnTerminal: func(_ context.Context, jobID string, _ bool, _ string) {
			if holds != nil {
				holds.Release(jobID)
			}
		},
	}
}

// PoolHolds is what bmc.configure takes from the runner-pool holds
// (ARCH-ISP): *runnerpools.Holds.
type PoolHolds interface {
	HoldForBMC(ctx context.Context, node, jobID string) (map[string]runnerpools.BoardUse, error)
	BMCHostRefusals(ctx context.Context, nodes []string) (map[string]string, error)
	StopJobs(ctx context.Context, node, byJob string) (runnerpools.StopOutcome, error)
	Changed() <-chan struct{}
	Release(jobID string, nodes ...string)
}

// stopCIJobTimeout bounds stop_ci_job. A normal stop is far inside it;
// reaching it means the board never freed, and nothing is pushed.
const stopCIJobTimeout = 10 * time.Minute

// The stop step's refusals.
const (
	msgStopUnconfirmable = "The CI job on %s could not be confirmed stopped (reference %s); nothing was changed. Try again, or resolve it on the runner pool's page."
	msgStopTimedOut      = "The CI job on %s did not stop within 10 minutes; nothing was changed. Try again."
	msgStopUnread        = "The control plane could not stop the CI job on %s; nothing was changed. Try again."
)

// sentenceError is an error whose text is a sentence a person reads as the
// job's error (ERR-MESSAGE); the string type follows storage's and
// updater's sentenceError.
type sentenceError string

func (e sentenceError) Error() string { return string(e) }

// configureStopCIJob ends the runner-pool job on the new host before push:
// each pass takes Changed(), then asks StopJobs. A free board goes on at
// once; a runner still starting waits for the next change; a row whose end
// cannot be confirmed refuses. There is no timer: the step's 10-minute
// bound is the only limit.
func configureStopCIJob(holds PoolHolds, log *slog.Logger) jobs.DoFn {
	return func(sc *jobs.StepCtx) (json.RawMessage, error) {
		spec, err := parseConfigureSpec(sc.Spec)
		if err != nil {
			return nil, err
		}
		if spec.Kind == "none" || holds == nil {
			return nil, nil
		}
		host := spec.HostNodeID
		asked := false
		for {
			ch := holds.Changed()
			out, err := holds.StopJobs(sc.Ctx, host, sc.JobID)
			if err != nil {
				if sc.Ctx.Err() != nil {
					return nil, sentenceError(fmt.Sprintf(msgStopTimedOut, host))
				}
				// The cause goes to the api log; the job error is the
				// sentence alone (ERR-MESSAGE).
				log.LogAttrs(sc.Ctx, slog.LevelError, "bmc: the CI job on the new host could not be stopped", slog.String("component", "bmc"),
					slog.String("event", "bmc.stop_ci_job_failed"), slog.String("job_id", sc.JobID), slog.String("node_id", host),
					slog.String("err", err.Error()))
				return nil, sentenceError(fmt.Sprintf(msgStopUnread, host))
			}
			switch {
			case out.Freed:
				if asked {
					sc.Log("info", fmt.Sprintf("the CI job on %s was stopped", host))
					log.LogAttrs(sc.Ctx, slog.LevelInfo, "bmc: the CI job on the new host was stopped", slog.String("component", "bmc"),
						slog.String("event", "bmc.stop_ci_job_done"), slog.String("job_id", sc.JobID), slog.String("node_id", host))
				}
				return nil, nil
			case out.Unconfirmable:
				log.LogAttrs(sc.Ctx, slog.LevelWarn, "bmc: the CI job on the new host could not be confirmed stopped", slog.String("component", "bmc"),
					slog.String("event", "bmc.stop_ci_job_refused"), slog.String("job_id", sc.JobID), slog.String("node_id", host),
					slog.String("code", out.Code), slog.String("correlation_id", out.CorrelationID))
				return nil, sentenceError(fmt.Sprintf(msgStopUnconfirmable, host, out.CorrelationID))
			}
			if !asked {
				sc.Log("info", fmt.Sprintf("stopping the CI job on %s before it becomes the BMC host", host))
				asked = true
			}
			select {
			case <-ch:
			case <-sc.Ctx.Done():
				return nil, sentenceError(fmt.Sprintf(msgStopTimedOut, host))
			}
		}
	}
}

// msgHoldUnread is validate's refusal when the new host's runner pool use
// could not be read.
const msgHoldUnread = "The control plane could not check whether a CI job is running on %s; nothing was changed. Try again."

// MsgCoordinatorUnread is the refusal when whether the new host runs a
// runner pool's coordinator could not be read (ERR-CLOSED).
const MsgCoordinatorUnread = "The control plane could not check whether %s runs a runner pool's coordinator; nothing was changed. Try again; the api log names the cause."

// refuseCoordinatorHost refuses making node the BMC host while it runs a
// runner pool's coordinator (geekdojo/geekdojo-brain#1233): the owner's
// sentence at WARN, or, when the check failed, MsgCoordinatorUnread with the
// cause at ERROR. nil holds nothing.
func refuseCoordinatorHost(ctx context.Context, holds PoolHolds, node, jobID string, log *slog.Logger) error {
	if holds == nil {
		return nil
	}
	refusals, err := holds.BMCHostRefusals(ctx, []string{node})
	if err != nil {
		log.LogAttrs(ctx, slog.LevelError, "bmc: whether the new host runs a runner pool coordinator could not be read", slog.String("component", "bmc"),
			slog.String("event", "bmc.coordinator_unread"), slog.String("job_id", jobID), slog.String("node_id", node), slog.String("err", err.Error()))
		return sentenceError(fmt.Sprintf(MsgCoordinatorUnread, node))
	}
	if r := refusals[node]; r != "" {
		log.LogAttrs(ctx, slog.LevelWarn, "bmc: the new host runs a runner pool coordinator", slog.String("component", "bmc"),
			slog.String("event", "bmc.coordinator_host_refused"), slog.String("job_id", jobID), slog.String("node_id", node))
		return sentenceError(r)
	}
	return nil
}

func parseConfigureSpec(raw json.RawMessage) (*ConfigureSpec, error) {
	var spec ConfigureSpec
	if err := json.Unmarshal(raw, &spec); err != nil {
		return nil, fmt.Errorf("invalid spec: %w", err)
	}
	if spec.Kind == "" {
		spec.Kind = "none"
	}
	if spec.HostNodeID == "" {
		return nil, errors.New("hostNodeId is required")
	}
	return &spec, nil
}

// ValidateSelection structurally validates a selection against the
// inventory: the kind must be supported+available (or none), and every
// referenced target must be a registered node. Deep per-driver checks
// (position format, device reachability) happen agent-side and come
// back as a typed nack — never a timeout.
func ValidateSelection(ctx context.Context, inv *inventory.Store, kind string, config json.RawMessage) error {
	if kind == "none" {
		return nil
	}
	if !proto.AvailableBMCBackend(kind) {
		return fmt.Errorf("backend %q is not an available selection", kind)
	}
	targets, err := selectionTargets(kind, config)
	if err != nil {
		return err
	}
	if len(targets) == 0 {
		return errors.New("selection has no targets")
	}
	seen := map[string]bool{}
	for _, id := range targets {
		if id == "" {
			return errors.New("selection has an empty target node id")
		}
		if seen[id] {
			return fmt.Errorf("duplicate target %q", id)
		}
		seen[id] = true
		n, err := inv.Get(ctx, id)
		if err != nil {
			return fmt.Errorf("inventory lookup %q: %w", id, err)
		}
		if n == nil {
			return fmt.Errorf("target %q is not a registered node", id)
		}
	}
	return nil
}

// refuseInlineCredential refuses a spec whose config carries the backend's
// write-only credential. The HTTP handler strips it into its own settings key
// before building the spec, so only a spec built some other way — a hand-built
// job through POST /api/jobs — can carry it; running that job would record the
// credential in the job ledger's step results.
func refuseInlineCredential(kind string, config json.RawMessage) error {
	cred, ok := CredentialFor(kind)
	if !ok || len(config) == 0 {
		return nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(config, &m); err != nil {
		return nil // ValidateSelection names the malformed config
	}
	if _, present := m[cred.Field]; present {
		return fmt.Errorf("the %s credential (%q) must not be in a bmc.configure job's spec: it is stored write-only and added at dispatch. Configure the BMC through its settings", kind, cred.Field)
	}
	return nil
}

// injectJSONField returns raw with field set — used to attach the
// unlock to the bus command without it ever touching the job spec. It is
// where the credential leaves its secret.Value, into the configure command.
func injectJSONField(raw json.RawMessage, field string, value secret.Value) (json.RawMessage, error) {
	m := map[string]any{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, fmt.Errorf("config decode: %w", err)
		}
	}
	m[field] = string(value.Reveal())
	out, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// selectionTargets extracts the referenced node-ids from a per-kind
// config blob.
func selectionTargets(kind string, config json.RawMessage) ([]string, error) {
	switch kind {
	case "mock":
		var sel struct {
			Targets []string `json:"targets"`
		}
		if len(config) > 0 {
			if err := json.Unmarshal(config, &sel); err != nil {
				return nil, fmt.Errorf("mock config: %w", err)
			}
		}
		return sel.Targets, nil
	case "bitscope":
		var sel struct {
			Targets []struct {
				Pos    string `json:"pos"`
				NodeID string `json:"node_id"`
			} `json:"targets"`
		}
		if err := json.Unmarshal(config, &sel); err != nil {
			return nil, fmt.Errorf("bitscope config: %w", err)
		}
		out := make([]string, 0, len(sel.Targets))
		for _, t := range sel.Targets {
			out = append(out, t.NodeID)
		}
		return out, nil
	case "turingpi":
		// Shape mirrors the agent's NewFromSelection case exactly — that
		// is the contract, and a mismatch here would validate cleanly and
		// then fail on the node.
		var sel turingPiSelection
		if err := json.Unmarshal(config, &sel); err != nil {
			return nil, fmt.Errorf("turingpi config: %w", err)
		}
		if strings.TrimSpace(sel.Endpoint) == "" {
			return nil, errors.New("turingpi config: endpoint is required")
		}
		if strings.TrimSpace(sel.User) == "" {
			return nil, errors.New("turingpi config: username is required (the BMC requires auth)")
		}
		if reason := sel.unusable(); reason != "" {
			return nil, fmt.Errorf("turingpi config: %s", reason)
		}
		seenSlot := map[int]string{}
		out := make([]string, 0, len(sel.Targets))
		for _, t := range sel.Targets {
			if t.Slot < 1 || t.Slot > 4 {
				return nil, fmt.Errorf("turingpi config: node %q has slot %d, want 1..4", t.NodeID, t.Slot)
			}
			if prev, dup := seenSlot[t.Slot]; dup {
				return nil, fmt.Errorf("turingpi config: nodes %q and %q both claim slot %d", prev, t.NodeID, t.Slot)
			}
			seenSlot[t.Slot] = t.NodeID
			out = append(out, t.NodeID)
		}
		return out, nil
	}
	return nil, fmt.Errorf("no config schema for backend %q", kind)
}

// turingPiSelection is the stored/validated shape of a Turing Pi selection.
// The two retired TLS fields are still PARSED, and only so that a selection
// carrying them can be recognised and refused by name; nothing is ever built
// from them (geekdojo/geekdojo-brain#548).
type turingPiSelection struct {
	Endpoint string `json:"endpoint"`
	User     string `json:"user"`
	// Pin is the device pin for the board's key, the same encoding as the bus
	// pin. The only way this driver trusts a board.
	Pin string `json:"pin,omitempty"`
	// Fingerprint is the retired cert-DER pin.
	Fingerprint string `json:"fingerprint,omitempty"`
	// Insecure is the retired "accept any certificate" switch.
	Insecure bool `json:"insecure_skip_verify,omitempty"`
	Targets  []struct {
		NodeID string `json:"node_id"`
		Slot   int    `json:"slot"`
	} `json:"targets"`
}

// unusable reports why this selection cannot be dispatched, or "" when it can.
//
// The three refusals, in the order an operator meets them:
//
//   - insecure_skip_verify accepted ANY certificate, so the BMC password — an
//     account that also serves SSH and controls power for every node in the
//     chassis — went to whatever answered;
//   - an http:// endpoint sent that password in clear, in a Basic header;
//   - a cert-DER fingerprint is the retired pin form. It is not weaker, it is
//     simply not what the driver checks any more, and a pin the driver cannot
//     check is not a pin.
//
// Each of them means the same thing for a STORED selection: the board has to
// be detected again and its pin accepted, which is the one moment trust is
// established. Nothing is dispatched, and no credential moves, until then.
func (s turingPiSelection) unusable() string {
	if s.Insecure {
		return "this board was configured to accept any certificate, which is no longer supported — detect the board again and accept its pin"
	}
	if scheme := endpointScheme(s.Endpoint); scheme != "" && scheme != "https" {
		return fmt.Sprintf("this board's address uses %s, which would send its credentials over the network in clear — detect the board again at an https address and accept its pin", scheme)
	}
	pin := strings.TrimSpace(s.Pin)
	if pin == "" {
		if strings.TrimSpace(s.Fingerprint) != "" {
			return "this board is pinned by a certificate fingerprint, which the agent no longer checks — detect the board again and accept its pin"
		}
		return "this board has no pin — detect the board again and accept its pin"
	}
	if _, err := proto.ParseDevicePin(pin); err != nil {
		return "this board's pin is not readable — detect the board again and accept its pin"
	}
	return ""
}

// endpointScheme returns the scheme an endpoint names, or "" when it names
// none (a bare host, which the agent reads as https).
func endpointScheme(endpoint string) string {
	e := strings.TrimSpace(endpoint)
	scheme, _, found := strings.Cut(e, "://")
	if !found {
		return ""
	}
	return strings.ToLower(scheme)
}

// RedetectNeeded reports why a STORED selection cannot be dispatched to its
// host, or "" when it can. It is the read-side twin of the validation above:
// the api refuses to store a selection like this, but selections stored before
// geekdojo/geekdojo-brain#548 are already on disk, and they must not be pushed
// — pushing carries the operator's device password with them.
//
// Callers: the registration reconcile, which stands down instead of re-pushing
// on a loop, and the settings view, which tells the operator why the section
// is asking them to detect the board again.
func RedetectNeeded(kind string, config json.RawMessage) string {
	if kind != "turingpi" || len(config) == 0 {
		return ""
	}
	var sel turingPiSelection
	if err := json.Unmarshal(config, &sel); err != nil {
		return "this board's stored settings could not be read — detect the board again"
	}
	return sel.unusable()
}

// MsgHostMoveUnread is validate's refusal when the recorded BMC host or the
// former-host list could not be read: a move could then leave the old host
// unbarred (F-1233-73). The cause goes to the api log (ERR-MESSAGE).
const MsgHostMoveUnread = "The control plane could not read the cluster's current BMC host settings; nothing was changed. Try again; the api log names the cause."

// readHostMove reads the recorded BMC host and the former-host list, the
// facts a move writes at record. Either read failing refuses with
// MsgHostMoveUnread and logs the cause at ERROR.
func readHostMove(ctx context.Context, st *setup.Store, jobID string, log *slog.Logger) error {
	unread := func(what string, err error) error {
		log.LogAttrs(ctx, slog.LevelError, "bmc: the recorded BMC host settings could not be read", slog.String("component", "bmc"),
			slog.String("event", "bmc.host_move_unread"), slog.String("job_id", jobID), slog.String("setting", what),
			slog.String("err", err.Error()))
		return sentenceError(MsgHostMoveUnread)
	}
	if _, err := st.Get(ctx, setup.KeyBMCHostNode); err != nil {
		return unread(setup.KeyBMCHostNode, err)
	}
	if _, err := FormerHosts(ctx, st); err != nil {
		return unread(KeyFormerHosts, err)
	}
	return nil
}

func configureValidate(inv *inventory.Store, st *setup.Store, sessions *SessionManager, powerRunning RunningPowerJobsFn, holds PoolHolds, log *slog.Logger) jobs.DoFn {
	return func(sc *jobs.StepCtx) (json.RawMessage, error) {
		spec, err := parseConfigureSpec(sc.Spec)
		if err != nil {
			return nil, err
		}
		if err := refuseInlineCredential(spec.Kind, spec.Config); err != nil {
			return nil, err
		}
		if err := ValidateSelection(sc.Ctx, inv, spec.Kind, spec.Config); err != nil {
			return nil, err
		}
		if spec.Kind != "none" {
			host, err := inv.Get(sc.Ctx, spec.HostNodeID)
			if err != nil {
				return nil, fmt.Errorf("host lookup: %w", err)
			}
			if host == nil {
				return nil, fmt.Errorf("host node %q is not registered", spec.HostNodeID)
			}
			if err := refuseCoordinatorHost(sc.Ctx, holds, spec.HostNodeID, sc.JobID, log); err != nil {
				return nil, err
			}
			if err := readHostMove(sc.Ctx, st, sc.JobID, log); err != nil {
				return nil, err
			}
		}
		// Don't yank the bus mid-use (bmc-settings.md §8): the operator
		// closes the console / waits for the power job instead.
		if n := sessions.Active(); n > 0 {
			return nil, fmt.Errorf("%d SoL session(s) open — close the console before reconfiguring BMC", n)
		}
		if powerRunning != nil {
			running, err := powerRunning(sc.Ctx)
			if err != nil {
				return nil, fmt.Errorf("check running power jobs: %w", err)
			}
			if running {
				return nil, errors.New("a bmc.power job is running — retry when it finishes")
			}
		}
		if spec.Kind != "none" && holds != nil {
			if _, err := holds.HoldForBMC(sc.Ctx, spec.HostNodeID, sc.JobID); err != nil {
				return nil, sentenceError(fmt.Sprintf(msgHoldUnread, spec.HostNodeID))
			}
		}
		sc.Log("info", fmt.Sprintf("bmc.configure kind=%s host=%s hash=%s", spec.Kind, spec.HostNodeID, spec.ConfigHash))
		return json.Marshal(spec)
	}
}

// configurePush delivers the selection to the host agent. The job spec
// deliberately carries NO secrets (job specs and step results are
// served unredacted by the jobs API and persist in the audit trail) —
// the bitscope unlock lives under its own settings key and is injected
// into the bus command here, at dispatch time only.
//
// It asks the coordinator rule again first (F-1233-64): stop_ci_job can wait
// up to 10 minutes, and a coordinator installed on the new host meanwhile
// passed validate. Asked here, before anything is sent, a refusal leaves the
// new host's agent unconfigured; asked after the push, it would leave that
// agent running the BMC while settings name the old host.
func configurePush(st *setup.Store, holds PoolHolds, log *slog.Logger) jobs.DoFn {
	return func(sc *jobs.StepCtx) (json.RawMessage, error) {
		spec, err := parseConfigureSpec(sc.Spec)
		if err != nil {
			return nil, err
		}
		if spec.Kind != "none" {
			if err := refuseCoordinatorHost(sc.Ctx, holds, spec.HostNodeID, sc.JobID, log); err != nil {
				return nil, err
			}
		}
		pushCfg := spec.Config
		if c, ok := CredentialFor(spec.Kind); ok {
			cred, cerr := StoredCredential(sc.Ctx, st, spec.Kind)
			if cerr != nil {
				return nil, cerr
			}
			defer cred.Destroy()
			if cred.Len() > 0 {
				pushCfg, err = injectJSONField(spec.Config, c.Field, cred)
				if err != nil {
					return nil, err
				}
			}
		}
		cmd, _ := json.Marshal(proto.BMCConfigureCmd{
			Kind:       spec.Kind,
			Config:     pushCfg,
			ConfigHash: spec.ConfigHash,
		})
		msg, err := sc.NATS.RequestWithContext(sc.Ctx, proto.BMCConfigureSubject(spec.HostNodeID), cmd)
		if err != nil {
			return nil, fmt.Errorf("configure rpc to %s: %w", spec.HostNodeID, err)
		}
		var ack proto.BMCConfigureAck
		if err := json.Unmarshal(msg.Data, &ack); err != nil {
			return nil, fmt.Errorf("decode ack: %w", err)
		}
		if !ack.OK {
			return nil, fmt.Errorf("host refused: %s", ack.Detail)
		}
		sc.Log("info", fmt.Sprintf("applied on %s (hash=%s)", spec.HostNodeID, ack.ConfigHash))
		return json.Marshal(ack)
	}
}

func configureRecord(st *setup.Store) jobs.DoFn {
	return func(sc *jobs.StepCtx) (json.RawMessage, error) {
		spec, err := parseConfigureSpec(sc.Spec)
		if err != nil {
			return nil, err
		}
		if spec.Kind == "none" {
			if err := st.Set(sc.Ctx, setup.KeyBMCBackend, ""); err != nil {
				return nil, err
			}
			if err := st.Set(sc.Ctx, setup.KeyBMCConfig, ""); err != nil {
				return nil, err
			}
			sc.Log("info", "bmc off — settings cleared")
			return json.Marshal(spec)
		}
		// The host being replaced goes on the former-host list before the
		// new host is written, so no failure between the two leaves it
		// unbarred; the new host comes off the list (a move back).
		old, err := st.Get(sc.Ctx, setup.KeyBMCHostNode)
		if err != nil {
			return nil, fmt.Errorf("read the recorded BMC host: %w", err)
		}
		if err := recordHostMove(sc.Ctx, st, old, spec.HostNodeID); err != nil {
			return nil, err
		}
		if err := st.Set(sc.Ctx, setup.KeyBMCBackend, spec.Kind); err != nil {
			return nil, err
		}
		if err := st.Set(sc.Ctx, setup.KeyBMCHostNode, spec.HostNodeID); err != nil {
			return nil, err
		}
		if err := st.Set(sc.Ctx, setup.KeyBMCConfig, string(spec.Config)); err != nil {
			return nil, err
		}
		sc.Log("info", "settings recorded")
		res := recordResult{ConfigureSpec: *spec}
		if old != spec.HostNodeID {
			res.OldHost = old
		}
		return json.Marshal(res)
	}
}

// recordResult is the record step's result: the spec, and the host it
// replaced ("" when the host did not move), which switch_off_old_host reads.
type recordResult struct {
	ConfigureSpec
	OldHost string `json:"oldHostNodeId,omitempty"`
}

// configureSwitchOffOldHost sends the host record replaced the off. Only an
// OK ack takes it off the former-host list. An old host that is offline or
// refuses stays on the list and barred, logged at WARN, and the job still
// succeeds: the new host runs the BMC, and the reconcile sends the off again
// when the old host registers.
func configureSwitchOffOldHost(st *setup.Store, log *slog.Logger) jobs.DoFn {
	return func(sc *jobs.StepCtx) (json.RawMessage, error) {
		var rec recordResult
		if raw := sc.PriorResults["record"]; len(raw) > 0 {
			if err := json.Unmarshal(raw, &rec); err != nil {
				return nil, fmt.Errorf("decode the record step's result: %w", err)
			}
		}
		if rec.OldHost == "" {
			return nil, nil
		}
		if switchOffFormerHost(sc.Ctx, sc.NATS, st, rec.OldHost, "job:"+sc.JobID, log) {
			sc.Log("info", fmt.Sprintf("the old BMC host %s switched its BMC off", rec.OldHost))
		} else {
			sc.Log("warn", fmt.Sprintf("the old BMC host %s has not confirmed its BMC is off; it stays out of runner pools, and the off is sent again when it registers", rec.OldHost))
		}
		return nil, nil
	}
}

// ── Per-kind credential handling ─────────────────────────────────────────
//
// Job specs and step results are served unredacted by the jobs API and
// persist in the audit trail, so no backend's credential may ride inside
// KeyBMCConfig or a job spec (security review, CP #34). Each kind that
// has one declares it here instead: the handler strips it into its own
// settings key on write, and the push step injects it into the bus
// command at dispatch time only.
//
// This started as `if kind == "bitscope"` in four places. Turing Pi made
// that a pattern rather than a special case, so it is a table now —
// adding the chassis backend later is one line, not another four-site
// edit that can be half-done.
type CredentialField struct {
	Field       string // JSON field in the config blob
	SettingsKey string // settings key it is stored under instead
}

var backendCredentials = map[string]CredentialField{
	"bitscope": {Field: "unlock", SettingsKey: setup.KeyBMCBitscopeUnlock},
	"turingpi": {Field: "pass", SettingsKey: setup.KeyBMCTuringPiPass},
}

// CredentialFor reports the credential field for a backend kind, if it
// has one. Kinds absent from the table (mock) carry no secret.
func CredentialFor(kind string) (CredentialField, bool) {
	c, ok := backendCredentials[kind]
	return c, ok
}

// StoredCredential returns the persisted credential for a kind as a
// secret.Value the caller destroys. A kind with no credential (mock), or
// one with none stored, gives the zero Value and a nil error. A store read
// that fails is an error, never an empty credential: a caller that hashed or
// sent an empty one would push a configuration the operator never chose.
func StoredCredential(ctx context.Context, st *setup.Store, kind string) (secret.Value, error) {
	c, ok := CredentialFor(kind)
	if !ok {
		return secret.Value{}, nil
	}
	v, err := loadCredential(ctx, st, c)
	if err != nil {
		return secret.Value{}, fmt.Errorf("read %s credential: %w", kind, err)
	}
	return v, nil
}

// loadCredential is the one reader of a BMC credential's settings key. An
// absent setting is the zero Value with no error (setup.Store.Get reads it
// as "").
func loadCredential(ctx context.Context, st *setup.Store, c CredentialField) (secret.Value, error) {
	v, err := st.Get(ctx, c.SettingsKey)
	if err != nil {
		return secret.Value{}, err
	}
	if v == "" {
		return secret.Value{}, nil
	}
	return secret.New([]byte(v)), nil
}
