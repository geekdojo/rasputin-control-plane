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
// It also sends the off to a former BMC host (KeyFormerHosts) when that node
// registers, directly over the bus to nc, never as a bmc.configure job: a
// node that acknowledges comes off the list and may join a runner pool again
// (geekdojo/geekdojo-brain#1233, F-1233-73). It stands down while a
// bmc.configure job is in flight, as the re-push does, never sends the off
// to the recorded host, and sends at most one off per node a minute (an
// agent re-registers after every off, so a refusal would otherwise loop).
// The off is sent only when settings record both a backend and a host, and
// never to a node whose registration says its backend is pinned by its
// environment: with no host or backend recorded (a rebuilt control plane
// keeps none while the host agent keeps its selection) an off would remove
// the cluster's only power control.
//
// A node that registers advertising an active BMC backend and is not the
// recorded host (including when none is recorded) is put on the list, so it
// is barred from runner pools: a host moved under an earlier release, before
// the list existed, still runs its backend with its credential.
//
// Once subscribed, it sends the off once to every node already on the list,
// under the same rules, since a registration that arrived before the
// subscription was missed. The pinned marker rides only on a registration,
// so this one send can reach a pinned agent, which refuses it
// (agent/internal/bmc/host.go) and stays barred.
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
	r := &reconciler{st: st, busy: busy, submit: submit, log: logger, mac: mac, nc: nc, now: time.Now}
	sub, err := nc.Subscribe("rasputin.node.*.evt.registered", func(m *nats.Msg) { r.onRegistered(m.Subject, m.Data) })
	if err != nil {
		return nil, err
	}
	go r.switchOffListed()
	return func() { _ = sub.Unsubscribe() }, nil
}

type reconciler struct {
	st     *setup.Store
	busy   BusyFn
	submit SubmitFn
	log    *slog.Logger
	mac    Fingerprinter
	// nc carries the off to a former host.
	nc *nats.Conn
	// now is the rate limit's clock; nil is time.Now.
	now func() time.Time

	mu            sync.Mutex
	lastHash      string
	lastSubmitted time.Time
	// lastOff is when each former host was last sent the off.
	lastOff map[string]time.Time
}

func (r *reconciler) onRegistered(subject string, data []byte) {
	// The host id comes from the subject, which the bus scopes to the
	// publisher's credential; a payload naming a different node is dropped.
	ev, err := busident.DecodeRegistered(subject, data)
	if err != nil {
		return
	}
	pinned := false
	if ev.Metadata != nil {
		pinned, _ = ev.Metadata[proto.MetadataBMCConfigPinned].(bool)
	}
	if advertisesBMC(ev) {
		r.barLiveBackend(ev.NodeID)
	}
	r.switchOffIfFormer(ev.NodeID, pinned)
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
	if r.lastHash == desired && r.clock().Sub(r.lastSubmitted) < time.Minute {
		r.mu.Unlock()
		return
	}
	r.lastHash = desired
	r.lastSubmitted = r.clock()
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

func (r *reconciler) clock() time.Time {
	if r.now == nil {
		return time.Now()
	}
	return r.now()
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

// unreadLog logs, at ERROR, a BMC host setting that could not be read; no
// off is sent on it.
func (r *reconciler) unreadLog(ctx context.Context, node, what string, err error) {
	r.log.LogAttrs(ctx, slog.LevelError, "bmc: reconcile: a BMC host setting could not be read; no off sent",
		slog.String("component", "bmc"), slog.String("event", "bmc.former_hosts_unread"),
		slog.String("node_id", node), slog.String("setting", what), slog.String("err", err.Error()))
}

// barLiveBackend puts node, which advertises an active BMC backend, on the
// former-host list unless it is the recorded host. With no host recorded it
// is listed too, and with the host unreadable it is listed (fail closed):
// listing only keeps a node out of runner pools. It stands down while a
// bmc.configure job is in flight, since the job's own host may register
// before its record step writes it, and the record step owns the list then.
func (r *reconciler) barLiveBackend(node string) {
	ctx, cancel := context.WithTimeout(context.Background(), switchOffTimeout)
	defer cancel()
	if r.busy != nil {
		if b, berr := r.busy(ctx); berr == nil && b {
			return
		}
	}
	host, err := r.st.Get(ctx, setup.KeyBMCHostNode)
	if err != nil {
		r.unreadLog(ctx, node, setup.KeyBMCHostNode, err)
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
		r.unreadLog(ctx, node, KeyFormerHosts, err)
		return
	}
	if added {
		r.log.LogAttrs(ctx, slog.LevelWarn, "bmc: a node that is not the recorded BMC host runs a BMC backend; it is barred from runner pools until it confirms its BMC is off",
			slog.String("component", "bmc"), slog.String("event", "bmc.live_backend_barred"),
			slog.String("node_id", node), slog.String("recorded_host", host))
	}
}

// switchOffListed sends the off once to every node on the former-host list,
// under switchOffIfFormer's rules. It runs once the reconcile has subscribed.
func (r *reconciler) switchOffListed() {
	ctx, cancel := context.WithTimeout(context.Background(), switchOffTimeout)
	former, err := FormerHosts(ctx, r.st)
	cancel()
	if err != nil {
		r.unreadLog(context.Background(), "", KeyFormerHosts, err)
		return
	}
	for _, node := range former {
		r.switchOffIfFormer(node, false)
	}
}

// switchOffIfFormer sends node the off when it is on the former-host list,
// settings record both a backend and a host, it is not the recorded host, it
// is not pinned by its environment, no bmc.configure job is in flight and it
// was not sent one in the last minute. An unreadable list or setting sends
// nothing and logs at ERROR: the node stays barred, since every rule refuses
// on the same unreadable list.
func (r *reconciler) switchOffIfFormer(node string, pinned bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*switchOffTimeout)
	defer cancel()
	former, err := FormerHosts(ctx, r.st)
	if err != nil {
		r.unreadLog(ctx, node, KeyFormerHosts, err)
		return
	}
	if !slices.Contains(former, node) || pinned {
		return // a pinned node stays listed; its env owns its backend
	}
	kind, err := r.st.Get(ctx, setup.KeyBMCBackend)
	if err != nil {
		r.unreadLog(ctx, node, setup.KeyBMCBackend, err)
		return
	}
	host, err := r.st.Get(ctx, setup.KeyBMCHostNode)
	if err != nil {
		r.unreadLog(ctx, node, setup.KeyBMCHostNode, err)
		return
	}
	if kind == "" || host == "" || node == host {
		// No backend or host recorded: the node may run the cluster's only
		// power control. Never switch off the recorded host.
		return
	}
	if r.busy != nil {
		if b, berr := r.busy(ctx); berr != nil || b {
			return // the running configure job owns the list
		}
	}
	r.mu.Lock()
	if last, ok := r.lastOff[node]; ok && r.clock().Sub(last) < time.Minute {
		r.mu.Unlock()
		return
	}
	if r.lastOff == nil {
		r.lastOff = map[string]time.Time{}
	}
	r.lastOff[node] = r.clock()
	r.mu.Unlock()
	if switchOffFormerHost(ctx, r.nc, r.st, node, "system:bmc-reconcile", r.log) {
		r.mu.Lock()
		delete(r.lastOff, node)
		r.mu.Unlock()
	}
}
