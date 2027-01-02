package bmc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/busident"
	"github.com/geekdojo/rasputin-control-plane/api/internal/credmac"
	"github.com/geekdojo/rasputin-control-plane/api/internal/setup"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/nats-io/nats.go"
)

// SubmitFn submits a job (matches the runner's Submit shape closed over
// in main).
type SubmitFn func(ctx context.Context, kind string, spec any, createdBy string) error

// BusyFn reports whether a bmc.configure job is queued or running.
type BusyFn func(ctx context.Context) (bool, error)

// StartReconcile subscribes to node registration events and re-pushes
// the desired BMC selection when the configured host re-registers with
// a stale (or missing) config hash — the reflash/missed-push recovery
// path (bmc-settings.md §4). Event-driven only: selection changes flow
// through the bmc.configure saga, so registration is the only moment
// drift can surface; there is no ticker. Env-pinned hosts are skipped —
// the pin is authoritative and visible in Settings.
//
// busy guards a race the bench caught on day one: a configure push
// makes the host re-register BEFORE the job's record step updates
// settings, so mid-job the advertised and desired states legitimately
// disagree — a deconfigure looked like drift and got resurrected.
// While any bmc.configure job is in flight the reconciler stands down;
// the running job is already converging the cluster.
//
// A node that registers advertising an active BMC backend and is not the
// recorded host (including when none is recorded) is put on the former-host
// list (KeyFormerHosts), so it is barred from runner pools for good
// (geekdojo/geekdojo-brain#1233): a host moved under an earlier release,
// before the list existed, still runs its backend with its credential.
// Nothing is sent to it.
//
// logger records the failures that stop a re-push (an unreadable
// credential) and each re-push; mac keys the desired selection's fingerprint
// (ConfigHash). A nil one of either is refused, and nothing is subscribed.
func StartReconcile(nc *nats.Conn, st *setup.Store, busy BusyFn, submit SubmitFn, logger *slog.Logger, mac Fingerprinter) (unsubscribe func(), err error) {
	if logger == nil {
		return nil, errors.New("bmc: StartReconcile needs a logger; nil was passed")
	}
	if mac == nil {
		return nil, errors.New("bmc: StartReconcile needs a Fingerprinter; nil was passed")
	}
	r := &reconciler{st: st, busy: busy, submit: submit, log: logger, mac: mac}
	sub, err := nc.Subscribe("rasputin.node.*.evt.registered", func(m *nats.Msg) { r.onRegistered(m.Subject, m.Data) })
	if err != nil {
		return nil, err
	}
	return func() { _ = sub.Unsubscribe() }, nil
}

type reconciler struct {
	st     *setup.Store
	busy   BusyFn
	submit SubmitFn
	log    *slog.Logger
	mac    Fingerprinter

	mu            sync.Mutex
	lastHash      string
	lastSubmitted time.Time
}

func (r *reconciler) onRegistered(subject string, data []byte) {
	// The host id comes from the subject, which the bus scopes to the
	// publisher's credential; a payload naming a different node is dropped.
	ev, err := busident.DecodeRegistered(subject, data)
	if err != nil {
		return
	}
	if advertisesBMC(ev) {
		r.barLiveBackend(ev.NodeID)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	kind, err := r.st.Get(ctx, setup.KeyBMCBackend)
	if err != nil || kind == "" {
		return // BMC off in settings — nothing to converge toward
	}
	hostID, err := r.st.Get(ctx, setup.KeyBMCHostNode)
	if err != nil || hostID == "" || ev.NodeID != hostID {
		return
	}
	if ev.Metadata != nil {
		if pinned, ok := ev.Metadata[proto.MetadataBMCConfigPinned].(bool); ok && pinned {
			return // env pin is authoritative; Settings shows it read-only
		}
	}
	stored, err := r.st.Get(ctx, setup.KeyBMCConfig)
	if err != nil {
		return
	}
	// A config recorded before the credential had its own settings key can
	// still carry it inline. The spec built below goes into the job ledger,
	// and the configure validate step refuses one carrying a credential, so
	// it is moved to its key here first. The job's record step then writes
	// the stripped config back.
	cfg, err := moveLegacyCredential(ctx, r.st, kind, json.RawMessage(stored))
	if err != nil {
		r.log.ErrorContext(ctx, "bmc: reconcile: could not move the stored credential; not re-pushing",
			"host", hostID, "kind", kind, "err", err)
		return
	}
	// A stored selection that predates the pinned-TLS rule is NOT re-pushed:
	// the push carries the operator's device password to a board this api can
	// no longer say it trusts. The operator detects the board again, which
	// stores a selection this passes (geekdojo/geekdojo-brain#548). Logged
	// once per registration rather than submitted on a loop.
	if reason := RedetectNeeded(kind, cfg); reason != "" {
		log.Printf("bmc: host %s registered, but its stored %s selection is not dispatchable: %s", hostID, kind, reason)
		return
	}
	// An unreadable credential refuses the re-push: hashing an empty one
	// would push a selection without it.
	cred, err := StoredCredential(ctx, r.st, kind)
	if err != nil {
		r.log.ErrorContext(ctx, "bmc: reconcile: credential unreadable; not re-pushing",
			"host", hostID, "kind", kind, "err", err)
		return
	}
	defer cred.Destroy()
	desired := ConfigHash(r.mac, kind, cfg, cred)
	var advertised string
	if ev.Metadata != nil {
		advertised, _ = ev.Metadata[proto.MetadataBMCConfigHash].(string)
	}
	if advertised == desired {
		return
	}
	if r.busy != nil {
		if b, berr := r.busy(ctx); berr != nil || b {
			return // an in-flight configure job is already converging
		}
	}

	// Debounce: registration events burst on reconnect storms; one
	// re-push per desired hash per minute is plenty.
	r.mu.Lock()
	if r.lastHash == desired && time.Since(r.lastSubmitted) < time.Minute {
		r.mu.Unlock()
		return
	}
	r.lastHash = desired
	r.lastSubmitted = time.Now()
	r.mu.Unlock()

	spec := ConfigureSpec{
		Kind: kind, HostNodeID: hostID,
		Config: cfg, ConfigHash: desired,
	}
	// No fingerprint value is logged: whether the host advertised a keyed one
	// says whether this is the one re-push an upgrade costs.
	r.log.InfoContext(ctx, "bmc: reconcile: re-pushing",
		"host", hostID, "kind", kind, "advertised_keyed", credmac.IsKeyed(advertised))
	if err := r.submit(ctx, "bmc.configure", spec, "system:bmc-reconcile"); err != nil {
		log.Printf("bmc: reconcile submit: %v", err)
	}
}

// moveLegacyCredential returns config without the backend's write-only
// credential field. A non-empty inline value is moved to the credential's
// settings key when that key is still empty; when both are set the settings
// key wins, as it already does at dispatch.
func moveLegacyCredential(ctx context.Context, st *setup.Store, kind string, config json.RawMessage) (json.RawMessage, error) {
	cred, ok := CredentialFor(kind)
	if !ok || len(config) == 0 {
		return config, nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(config, &m); err != nil {
		return config, nil // not an object: ValidateSelection refuses it in the job
	}
	raw, present := m[cred.Field]
	if !present {
		return config, nil
	}
	var inline string
	_ = json.Unmarshal(raw, &inline)
	existing, err := StoredCredential(ctx, st, kind)
	if err != nil {
		return nil, err
	}
	defer existing.Destroy()
	if inline != "" && existing.Len() == 0 {
		if err := st.Set(ctx, cred.SettingsKey, inline); err != nil {
			return nil, fmt.Errorf("move stored %s credential to its own key: %w", kind, err)
		}
	}
	delete(m, cred.Field)
	delete(m, cred.Field+"Set")
	return json.Marshal(m)
}

// advertisesBMC reports whether the registration says the node runs an
// active BMC backend: the agent advertises the bmc-targets capability and
// its targets only then (agent/cmd/rasputin-agent publishRegistered).
func advertisesBMC(ev proto.NodeRegisteredEvt) bool {
	if slices.Contains(ev.Capabilities, proto.CapabilityBMCTargets) {
		return true
	}
	return len(proto.NodeBMCCapabilities(&proto.Node{Metadata: ev.Metadata})) > 0
}

// barLiveBackend puts node, which advertises an active BMC backend, on the
// former-host list unless it is the recorded host, and logs it at WARN.
// With no host recorded it is listed too, and with the host unreadable it is
// listed (fail closed): listing only keeps a node out of runner pools. It
// stands down while a bmc.configure job is in flight, since the job's new
// host registers before its record step writes it, and the record step owns
// the list then. A list that cannot be read or written logs at ERROR; every
// runner-pool rule refuses on that same unreadable list.
func (r *reconciler) barLiveBackend(node string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if r.busy != nil {
		if b, berr := r.busy(ctx); berr == nil && b {
			return
		}
	}
	unread := func(what string, err error) {
		r.log.LogAttrs(ctx, slog.LevelError, "bmc: reconcile: a BMC host setting could not be read",
			slog.String("component", "bmc"), slog.String("event", "bmc.former_hosts_unread"),
			slog.String("node_id", node), slog.String("setting", what), slog.String("err", err.Error()))
	}
	host, err := r.st.Get(ctx, setup.KeyBMCHostNode)
	if err != nil {
		unread(setup.KeyBMCHostNode, err)
	} else if node == host {
		return
	}
	added := false
	if err := updateFormerHosts(ctx, r.st, func(list []string) []string {
		if slices.Contains(list, node) {
			return list
		}
		added = true
		return append(slices.Clone(list), node)
	}); err != nil {
		unread(KeyFormerHosts, err)
		return
	}
	if added {
		r.log.LogAttrs(ctx, slog.LevelWarn, "bmc: a node that is not the recorded BMC host runs a BMC backend; it is barred from runner pools for good",
			slog.String("component", "bmc"), slog.String("event", "bmc.live_backend_barred"),
			slog.String("node_id", node), slog.String("recorded_host", host))
	}
}
