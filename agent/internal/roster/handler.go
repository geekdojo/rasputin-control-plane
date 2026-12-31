// Package roster is the compute agent's half of the SSH guard's cluster roster
// (geekdojo/geekdojo-brain#1299): it answers roster.install by writing the
// roster file the rasputin-os guard applies, restarts the guard, reads back
// what the guard applied, and reports both on the node's registration. It
// also collects this node's interface addresses for the hostAddrs report,
// which every role sends (hostaddrs.go).
//
// The agent never applies netfilter rules itself: the guard is the one
// enforcer. And it never removes or empties the file on its own: a bus loss
// or an api that never sends leaves the file, and so the guard's rules, as
// they were.
package roster

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/nats-io/nats.go"

	"github.com/geekdojo/rasputin-control-plane/agent/internal/bus"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// GuardUnit is the rasputin-os unit that applies the roster.
const GuardUnit = "rasputin-ssh-guard.service"

// The paths the guard uses on Rasputin OS.
const (
	// GuardUnitFile is the unit file whose presence says the image has the
	// guard.
	GuardUnitFile = "/etc/systemd/system/" + GuardUnit
	// GuardRecordPath is the guard's outcome record.
	GuardRecordPath = "/run/rasputin-ssh-guard/outcome"
)

// WriteRemedy is the sentence the write-failure log line carries
// (F-1299-24): what the operator does, and that nothing else is needed.
const WriteRemedy = "Free space on the data partition (/var/lib/rasputin); the guard recovers by itself within 5 minutes."

// DefaultRestartTimeout bounds each guard restart (F-1299-37, ARCH-FACTS).
// It is set past the unit's own TimeoutStartSec=90s, so systemd fails a stuck
// run first; this bound is what marks the restart failed if systemd does not.
const DefaultRestartTimeout = 150 * time.Second

// UnitRunner restarts a systemd unit and returns once the restart has
// finished: for a oneshot, once its run has ended.
type UnitRunner interface {
	RestartUnit(ctx context.Context, unit string) error
}

// Writer atomically replaces path with data at mode 0600, syncing the
// directory. atrest.WriteSecretFile is the production one.
type Writer func(path string, data []byte) error

// Options are the handler's collaborators.
type Options struct {
	// FilePath is the roster file, proto.RosterFilePath on a node.
	FilePath string
	// UnitFile is the guard's unit file; when it does not exist the image
	// has no guard and the agent reports proto.SSHGuardAbsent.
	UnitFile string
	// RecordPath is the guard's outcome record.
	RecordPath string
	// Runner restarts the guard.
	Runner UnitRunner
	// RestartTimeout bounds each restart; DefaultRestartTimeout on a node.
	RestartTimeout time.Duration
	// Write writes the roster file.
	Write Writer
	// Reregister re-publishes this node's registration.
	Reregister func()
	// Log receives refusals and failures.
	Log *slog.Logger
}

// Handler answers roster.install and reports the guard's state.
type Handler struct {
	path, unitFile, recordPath string
	runner                     UnitRunner
	restartTimeout             time.Duration
	write                      Writer
	rereg                      func()
	log                        *slog.Logger

	// mu serialises installs and the start check.
	mu sync.Mutex

	// stateMu guards what this node reports, so a registration published
	// while an install runs reads a consistent pair without waiting on it.
	stateMu sync.Mutex
	// failure is the agent's own failed reason (write or drift), "" when
	// the last install or start check ended without one.
	failure string
	// reported is the pair the last registration carried.
	reported    report
	hasReported bool
}

// report is what the node's registration carries for the guard.
type report struct {
	clusterRoster, sshGuard string
}

// New builds the handler. Every option is required.
func New(o Options) (*Handler, error) {
	if o.FilePath == "" || o.UnitFile == "" || o.RecordPath == "" || o.Runner == nil || o.RestartTimeout <= 0 || o.Write == nil || o.Reregister == nil || o.Log == nil {
		return nil, errors.New("roster: Options needs FilePath, UnitFile, RecordPath, Runner, RestartTimeout, Write, Reregister and Log")
	}
	return &Handler{
		path: o.FilePath, unitFile: o.UnitFile, recordPath: o.RecordPath,
		runner: o.Runner, restartTimeout: o.RestartTimeout, write: o.Write, rereg: o.Reregister, log: o.Log,
	}, nil
}

// ServesRole reports whether a node of role r runs the handler: only a
// compute has the guard.
func ServesRole(r proto.NodeRole) bool { return r == proto.RoleCompute }

// Start runs the drift check against the file on disk (the guard has already
// run at boot), before the agent's first registration: when the guard's
// record is missing or names another roster than the file, it restarts the
// guard, at most twice (F-1299-16).
func (h *Handler) Start(ctx context.Context) {
	h.mu.Lock()
	defer h.mu.Unlock()
	file, err := h.readFile()
	if err != nil {
		h.log.ErrorContext(ctx, "roster: the cluster roster file could not be read", "path", h.path, "err", err.Error())
		return
	}
	if !h.guardPresent() {
		return
	}
	h.converge(ctx, file, false)
}

// Report is what this node's registration carries under
// proto.MetadataClusterRoster and proto.MetadataSSHGuard. It records the pair
// as the one last registered, so an install re-registers only when it
// changes either (F-1299-20).
func (h *Handler) Report() (clusterRoster, sshGuard string) {
	r := h.current()
	h.stateMu.Lock()
	h.reported, h.hasReported = r, true
	h.stateMu.Unlock()
	return r.clusterRoster, r.sshGuard
}

// Subscribe answers roster.install for nodeID on nc.
func (h *Handler) Subscribe(nc *nats.Conn, nodeID string) (*nats.Subscription, error) {
	subj := proto.RosterInstallSubject(nodeID)
	sub, err := nc.Subscribe(subj, func(m *nats.Msg) {
		// No deadline of its own: the slow part is the guard's restart,
		// which converge bounds with restartTimeout, and the api's request
		// is bounded by its job.
		h.Install(context.Background(), nodeID, m.Data, func(a proto.RosterInstallAck) { bus.Respond(m, a) })
	})
	if err != nil {
		return nil, fmt.Errorf("subscribe %s: %w", subj, err)
	}
	return sub, nil
}

// Install runs one roster.install: validate the payload, write it when its
// bytes differ from the file, restart the guard when the file changed or the
// guard's record does not name it, answer through respond, and then
// re-register only when what this node reports has changed.
func (h *Handler) Install(ctx context.Context, nodeID string, data []byte, respond func(proto.RosterInstallAck)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	ack := h.install(ctx, nodeID, data)
	respond(ack)
	now := h.current()
	h.stateMu.Lock()
	changed := !h.hasReported || h.reported != now
	h.stateMu.Unlock()
	if changed {
		h.rereg()
	}
}

func (h *Handler) install(ctx context.Context, nodeID string, data []byte) proto.RosterInstallAck {
	ack := proto.RosterInstallAck{NodeID: nodeID}
	var cmd proto.RosterInstallCmd
	err := json.Unmarshal(data, &cmd)
	if err == nil {
		_, err = proto.ParseRosterFileBMC(cmd.File)
	}
	if err != nil {
		h.log.WarnContext(ctx, "roster: roster.install refused; the file is left as it was", "path", h.path, "err", err.Error())
		ack.Detail = "the cluster roster was refused: " + err.Error()
		h.fillAck(&ack)
		return ack
	}
	cur, err := h.readFile()
	if err != nil {
		h.log.ErrorContext(ctx, "roster: the cluster roster file could not be read", "path", h.path, "err", err.Error())
		ack.Detail = "the cluster roster file could not be read: " + err.Error()
		h.fillAck(&ack)
		return ack
	}
	changed := cur == nil || !bytes.Equal(cur, cmd.File)
	if changed {
		if err := h.write(h.path, cmd.File); err != nil {
			dir := filepath.Dir(h.path)
			h.log.ErrorContext(ctx, "roster: The cluster roster could not be written to "+dir+": "+err.Error()+". "+WriteRemedy,
				"dir", dir, "err", err.Error())
			h.setFailure(proto.SSHGuardReasonWrite)
			ack.Detail = "the cluster roster could not be written to " + dir + ": " + err.Error()
			h.fillAck(&ack)
			return ack
		}
		ack.Changed = true
	}
	if h.guardPresent() {
		h.converge(ctx, cmd.File, changed)
	} else {
		h.setFailure("")
	}
	h.fillAck(&ack)
	state, reason := proto.ParseSSHGuardReport(h.current().sshGuard)
	switch {
	case state == proto.SSHGuardApplied || state == proto.SSHGuardAbsent:
		ack.OK = true
	case h.failureReason() == proto.SSHGuardReasonDrift:
		ack.Detail = "the SSH guard did not apply the cluster roster after two restarts"
	default:
		ack.Detail = "the SSH guard reports " + proto.SSHGuardReport(state, reason)
	}
	return ack
}

// converge restarts the guard when force is set or its record does not name
// file's fingerprint, and once more if it still does not; a record that still
// differs is failed/drift. Each restart is bounded by restartTimeout; one
// that runs past it is a failed restart. It sets or clears the agent's own
// failure.
func (h *Handler) converge(ctx context.Context, file []byte, force bool) {
	want := fingerprint(file)
	if !force {
		if rec, ok := h.readRecord(ctx); ok && rec.roster == want {
			h.setFailure("")
			return
		}
	}
	var lastErr error
	// range over a constant, not a counter: a mutated counter must not make
	// this loop endless (F-1299-42).
	for attempt := range 2 {
		if err := h.restart(ctx); err != nil {
			lastErr = err
			h.log.ErrorContext(ctx, "roster: restarting the SSH guard failed", "unit", GuardUnit, "attempt", attempt+1, "err", err.Error())
		}
		if rec, ok := h.readRecord(ctx); ok && rec.roster == want {
			h.setFailure("")
			return
		}
	}
	errText := ""
	if lastErr != nil {
		errText = lastErr.Error()
	}
	h.log.ErrorContext(ctx, "roster: the SSH guard's applied roster still differs from the file after two restarts",
		"path", h.path, "file_roster", want, "record", h.recordPath, "err", errText)
	h.setFailure(proto.SSHGuardReasonDrift)
}

// restart restarts the guard once, within restartTimeout. A restart still
// running at the deadline is a failure, whatever the runner returns.
func (h *Handler) restart(ctx context.Context) error {
	rctx, cancel := context.WithTimeout(ctx, h.restartTimeout)
	defer cancel()
	err := h.runner.RestartUnit(rctx, GuardUnit)
	if errors.Is(rctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("the restart did not finish within %s: %w", h.restartTimeout, rctx.Err())
	}
	return err
}

// current is the report as it stands now.
func (h *Handler) current() report {
	if !h.guardPresent() {
		file, _ := h.readFile()
		return report{clusterRoster: fingerprint(file), sshGuard: proto.SSHGuardAbsent}
	}
	var r report
	if rec, ok := h.readRecord(context.Background()); ok {
		r = report{clusterRoster: rec.roster, sshGuard: proto.SSHGuardReport(rec.state, rec.reason)}
	}
	if f := h.failureReason(); f != "" {
		r.sshGuard = proto.SSHGuardReport(proto.SSHGuardFailed, f)
	}
	return r
}

func (h *Handler) fillAck(ack *proto.RosterInstallAck) {
	file, _ := h.readFile()
	ack.Fingerprint = fingerprint(file)
	ack.GuardState, ack.GuardReason = proto.ParseSSHGuardReport(h.current().sshGuard)
}

func (h *Handler) setFailure(reason string) {
	h.stateMu.Lock()
	h.failure = reason
	h.stateMu.Unlock()
}

func (h *Handler) failureReason() string {
	h.stateMu.Lock()
	defer h.stateMu.Unlock()
	return h.failure
}

func (h *Handler) guardPresent() bool {
	_, err := os.Stat(h.unitFile)
	return err == nil
}

// readFile is the roster file's bytes, or nil with no error when there is
// none.
func (h *Handler) readFile() ([]byte, error) {
	b, err := os.ReadFile(h.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return b, err
}

// fingerprint is the roster's fingerprint, "" for no file.
func fingerprint(file []byte) string {
	if file == nil {
		return ""
	}
	return proto.RosterFingerprint(file)
}
