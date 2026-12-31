package roster

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/agent/internal/atrest"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

const rosterA = "rasputin-cluster-nodes 1\ncp-1 controlplane 192.168.1.2\nc2 compute 192.168.1.22\n"
const rosterB = "rasputin-cluster-nodes 1\ncp-1 controlplane 192.168.1.2\nc2 compute 192.168.1.23\n"

// rig is a handler over a temp directory with a fake guard: each restart
// writes the record for the file on disk, unless told not to.
type rig struct {
	t                      *testing.T
	path, unitFile, record string
	h                      *Handler
	logs                   *bytes.Buffer

	mu       sync.Mutex
	restarts int
	rereg    int
	events   []string
	runErr   error
	noApply  bool  // a restart leaves the record as it was
	writeErr error // the writer fails with this
}

func newRig(t *testing.T, guard bool) *rig {
	t.Helper()
	dir := t.TempDir()
	r := &rig{t: t, path: filepath.Join(dir, "agent-state", "cluster-nodes"), unitFile: filepath.Join(dir, "rasputin-ssh-guard.service"),
		record: filepath.Join(dir, "run", "outcome"), logs: &bytes.Buffer{}}
	if err := atrest.EnsureSecretDir(filepath.Dir(r.path)); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(r.record), 0o700); err != nil {
		t.Fatal(err)
	}
	if guard {
		if err := os.WriteFile(r.unitFile, []byte("[Unit]\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	h, err := New(Options{FilePath: r.path, UnitFile: r.unitFile, RecordPath: r.record, Runner: r,
		RestartTimeout: DefaultRestartTimeout, Write: r.write,
		Reregister: r.reregister, Log: slog.New(slog.NewTextHandler(r.logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	r.h = h
	return r
}

func (r *rig) RestartUnit(_ context.Context, unit string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if unit != GuardUnit {
		r.t.Errorf("restarted %q", unit)
	}
	r.restarts++
	if r.runErr != nil || r.noApply {
		return r.runErr
	}
	b, err := os.ReadFile(r.path)
	if err != nil {
		r.writeRecordLocked("waiting", "missing", "-")
		return nil
	}
	r.writeRecordLocked("applied", "ok", proto.RosterFingerprint(b))
	return nil
}

func (r *rig) writeRecordLocked(state, reason, roster string) {
	rec := fmt.Sprintf("state=%s\nreason=%s\nboot=b1\nroster=%s\nin4=1\nout4=2\nin6=0\nout6=0\n", state, reason, roster)
	if err := os.WriteFile(r.record, []byte(rec), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) writeRecord(state, reason, roster string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.writeRecordLocked(state, reason, roster)
}

func (r *rig) write(path string, data []byte) error {
	r.mu.Lock()
	err := r.writeErr
	r.mu.Unlock()
	if err != nil {
		return err
	}
	return atrest.WriteSecretFile(path, data)
}

func (r *rig) reregister() {
	r.mu.Lock()
	r.rereg++
	r.events = append(r.events, "rereg")
	r.mu.Unlock()
	r.h.Report() // what the registration reads
}

func (r *rig) counts() (restarts, rereg int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.restarts, r.rereg
}

func (r *rig) reset() {
	r.mu.Lock()
	r.restarts, r.rereg, r.events = 0, 0, nil
	r.mu.Unlock()
	r.logs.Reset()
}

func cmd(file string) []byte {
	b, _ := json.Marshal(proto.RosterInstallCmd{File: []byte(file)})
	return b
}

func (r *rig) install(file string) proto.RosterInstallAck {
	r.t.Helper()
	var got proto.RosterInstallAck
	r.h.Install(context.Background(), "c2", cmd(file), func(a proto.RosterInstallAck) {
		r.mu.Lock()
		r.events = append(r.events, "ack")
		r.mu.Unlock()
		got = a
	})
	return got
}

func (r *rig) putFile(file string) {
	r.t.Helper()
	if err := atrest.WriteSecretFile(r.path, []byte(file)); err != nil {
		r.t.Fatal(err)
	}
}

type fileStat struct {
	ino   uint64
	mtime time.Time
	bytes string
}

func (r *rig) stat() fileStat {
	r.t.Helper()
	fi, err := os.Stat(r.path)
	if err != nil {
		return fileStat{}
	}
	b, _ := os.ReadFile(r.path)
	return fileStat{ino: fi.Sys().(*syscall.Stat_t).Ino, mtime: fi.ModTime(), bytes: string(b)}
}

func fp(s string) string { return proto.RosterFingerprint([]byte(s)) }

// TC-1299-24 (a): a valid file new to disk is written by temp and rename at
// 0600, the guard is restarted once, the ack carries the file and the
// record, and rereg follows the ack exactly once.
func TestInstall_NewFile_TC1299_24a(t *testing.T) {
	r := newRig(t, true)
	r.writeRecord("waiting", "missing", "-")
	r.h.Report()
	ack := r.install(rosterA)
	if !ack.OK || !ack.Changed || ack.Fingerprint != fp(rosterA) || ack.GuardState != "applied" || ack.GuardReason != "ok" {
		t.Fatalf("ack = %+v", ack)
	}
	st := r.stat()
	if st.bytes != rosterA {
		t.Errorf("file = %q", st.bytes)
	}
	fi, _ := os.Stat(r.path)
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v", fi.Mode().Perm())
	}
	// Written by rename: no temp file is left beside it.
	ents, _ := os.ReadDir(filepath.Dir(r.path))
	if len(ents) != 1 {
		t.Errorf("directory holds %d entries, want only the roster", len(ents))
	}
	restarts, rereg := r.counts()
	if restarts != 1 || rereg != 1 {
		t.Errorf("restarts=%d rereg=%d, want 1 and 1", restarts, rereg)
	}
	if strings.Join(r.events, ",") != "ack,rereg" {
		t.Errorf("order = %v, want the ack before rereg", r.events)
	}
	if cr, g := r.h.Report(); cr != fp(rosterA) || g != "applied/ok" {
		t.Errorf("report = %q %q", cr, g)
	}
}

// TC-1299-24 (b): identical bytes and a matching record — the refresh send
// to a converged compute — write nothing, restart nothing and re-register
// nothing, ten times over.
func TestInstall_Converged_TC1299_24b(t *testing.T) {
	r := newRig(t, true)
	r.putFile(rosterA)
	r.writeRecord("applied", "ok", fp(rosterA))
	r.h.Report()
	before := r.stat()
	for i := 0; i < 10; i++ {
		ack := r.install(rosterA)
		if !ack.OK || ack.Changed {
			t.Fatalf("install %d ack = %+v", i, ack)
		}
	}
	if after := r.stat(); after != before {
		t.Errorf("file changed: %+v -> %+v", before, after)
	}
	if restarts, rereg := r.counts(); restarts != 0 || rereg != 0 {
		t.Errorf("restarts=%d rereg=%d, want 0 and 0", restarts, rereg)
	}
}

// TC-1299-24 (c): a refused payload leaves the file, logs a warn and
// restarts and re-registers nothing.
func TestInstall_Refused_TC1299_24c(t *testing.T) {
	r := newRig(t, true)
	r.putFile(rosterA)
	r.writeRecord("applied", "ok", fp(rosterA))
	r.h.Report()
	before := r.stat()
	for _, bad := range []string{"rasputin-cluster-nodes 1\nc2 compute 1.2.3.4 -j ACCEPT\n", ""} {
		ack := r.install(bad)
		if ack.OK || ack.Detail == "" {
			t.Errorf("ack = %+v", ack)
		}
	}
	var junk proto.RosterInstallAck
	r.h.Install(context.Background(), "c2", []byte("{not json"), func(a proto.RosterInstallAck) { junk = a })
	if junk.OK {
		t.Error("bad json acked OK")
	}
	if r.stat() != before {
		t.Error("file touched")
	}
	if restarts, rereg := r.counts(); restarts != 0 || rereg != 0 {
		t.Errorf("restarts=%d rereg=%d", restarts, rereg)
	}
	if !strings.Contains(r.logs.String(), "level=WARN") || strings.Contains(r.logs.String(), "ACCEPT") {
		t.Errorf("log = %s", r.logs)
	}
}

// TC-1299-24 (d): with no guard unit the file is written, nothing restarts,
// the guard is absent, and only the first install re-registers.
func TestInstall_NoGuard_TC1299_24d(t *testing.T) {
	r := newRig(t, false)
	r.h.Report()
	ack := r.install(rosterA)
	if !ack.OK || ack.GuardState != proto.SSHGuardAbsent || r.stat().bytes != rosterA {
		t.Fatalf("ack = %+v, file %q", ack, r.stat().bytes)
	}
	if restarts, rereg := r.counts(); restarts != 0 || rereg != 1 {
		t.Errorf("restarts=%d rereg=%d, want 0 and 1", restarts, rereg)
	}
	r.install(rosterA)
	if _, rereg := r.counts(); rereg != 1 {
		t.Errorf("second identical install re-registered (rereg=%d)", rereg)
	}
}

// TC-1299-24 (e), TC-1299-40 (the install half): a runner that fails and a
// record the run leaves unchanged give exactly two restarts and failed/drift
// with an error line; the same install again restarts twice and does not
// re-register.
func TestInstall_RunnerFails_TC1299_24e(t *testing.T) {
	r := newRig(t, true)
	r.writeRecord("waiting", "missing", "-")
	r.h.Report()
	r.runErr = errors.New("exit status 1")
	ack := r.install(rosterA)
	if ack.OK || ack.GuardState != proto.SSHGuardFailed || ack.GuardReason != proto.SSHGuardReasonDrift {
		t.Fatalf("ack = %+v", ack)
	}
	if restarts, rereg := r.counts(); restarts != 2 || rereg != 1 {
		t.Errorf("restarts=%d rereg=%d, want 2 and 1", restarts, rereg)
	}
	if !strings.Contains(r.logs.String(), "level=ERROR") {
		t.Errorf("no error line: %s", r.logs)
	}
	if _, g := r.h.Report(); g != "failed/drift" {
		t.Errorf("sshGuard = %q", g)
	}
	r.reset()
	r.install(rosterA)
	if restarts, rereg := r.counts(); restarts != 2 || rereg != 0 {
		t.Errorf("again: restarts=%d rereg=%d, want 2 and 0", restarts, rereg)
	}
}

// TC-1299-24 (f) and (g): identical bytes with a record that names another
// roster, or no record, restart the guard without a write; the fresh record
// makes the ack OK and the changed clusterRoster re-registers once.
func TestInstall_RecordStaleOrMissing_TC1299_24fg(t *testing.T) {
	for _, name := range []string{"stale record", "no record"} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, true)
			r.putFile(rosterA)
			if name == "stale record" {
				r.writeRecord("applied", "ok", fp(rosterB))
			}
			r.h.Report()
			before := r.stat()
			ack := r.install(rosterA)
			if !ack.OK || ack.Changed {
				t.Fatalf("ack = %+v", ack)
			}
			if r.stat() != before {
				t.Error("file written")
			}
			if restarts, rereg := r.counts(); restarts != 1 || rereg != 1 {
				t.Errorf("restarts=%d rereg=%d, want 1 and 1", restarts, rereg)
			}
		})
	}
}

// TC-1299-24 (h), F-1299-24: a write that fails with ENOSPC leaves the file
// and the record, restarts nothing, reports failed/write with one error line
// naming the directory, the error and the remedy, and re-registers once; a
// repeat re-registers nothing; a write that then succeeds applies and
// re-registers once.
func TestInstall_WriteFails_TC1299_24h(t *testing.T) {
	r := newRig(t, true)
	r.putFile(rosterB)
	r.writeRecord("applied", "ok", fp(rosterB))
	r.h.Report()
	before := r.stat()
	recBefore, _ := os.ReadFile(r.record)
	r.writeErr = fmt.Errorf("write %s: %w", r.path, syscall.ENOSPC)
	ack := r.install(rosterA)
	if ack.OK || ack.GuardState != "failed" || ack.GuardReason != "write" || !strings.Contains(ack.Detail, "no space left on device") {
		t.Fatalf("ack = %+v", ack)
	}
	recAfter, _ := os.ReadFile(r.record)
	if r.stat() != before || !bytes.Equal(recBefore, recAfter) {
		t.Error("file or record changed")
	}
	if restarts, rereg := r.counts(); restarts != 0 || rereg != 1 {
		t.Errorf("restarts=%d rereg=%d, want 0 and 1", restarts, rereg)
	}
	var errLines []string
	for _, l := range strings.Split(r.logs.String(), "\n") {
		if strings.Contains(l, "level=ERROR") {
			errLines = append(errLines, l)
		}
	}
	if len(errLines) != 1 {
		t.Fatalf("error lines = %q", errLines)
	}
	for _, want := range []string{filepath.Dir(r.path), "no space left on device", WriteRemedy} {
		if !strings.Contains(errLines[0], want) {
			t.Errorf("error line lacks %q: %s", want, errLines[0])
		}
	}
	if !strings.Contains(WriteRemedy, "/var/lib/rasputin") || !strings.Contains(WriteRemedy, "recovers by itself") {
		t.Errorf("remedy = %q", WriteRemedy)
	}
	r.reset()
	r.install(rosterA)
	if restarts, rereg := r.counts(); restarts != 0 || rereg != 0 {
		t.Errorf("repeat: restarts=%d rereg=%d, want 0 and 0", restarts, rereg)
	}
	r.reset()
	r.writeErr = nil
	ack = r.install(rosterA)
	if !ack.OK || ack.GuardState != "applied" {
		t.Fatalf("recovered ack = %+v", ack)
	}
	if _, rereg := r.counts(); rereg != 1 {
		t.Errorf("recovery rereg=%d, want 1", rereg)
	}
}

// TC-1299-24 (i): a hand-edited file is rewritten to the payload and the
// guard restarted once; both reported values are unchanged, so no rereg.
func TestInstall_HandEdit_TC1299_24i(t *testing.T) {
	r := newRig(t, true)
	r.putFile(rosterB) // the hand edit
	r.writeRecord("applied", "ok", fp(rosterA))
	r.h.Report()
	ack := r.install(rosterA)
	if !ack.OK || !ack.Changed || r.stat().bytes != rosterA {
		t.Fatalf("ack = %+v, file %q", ack, r.stat().bytes)
	}
	if restarts, rereg := r.counts(); restarts != 1 || rereg != 0 {
		t.Errorf("restarts=%d rereg=%d, want 1 and 0", restarts, rereg)
	}
}

// TC-1299-24: concurrent installs run one after the other.
func TestInstall_Serialised_TC1299_24(t *testing.T) {
	r := newRig(t, true)
	r.h.Report()
	var running, most int
	var mu sync.Mutex
	slowRunner := runnerFunc(func(ctx context.Context, unit string) error {
		mu.Lock()
		running++
		if running > most {
			most = running
		}
		mu.Unlock()
		time.Sleep(20 * time.Millisecond)
		err := r.RestartUnit(ctx, unit)
		mu.Lock()
		running--
		mu.Unlock()
		return err
	})
	r.h.runner = slowRunner
	var wg sync.WaitGroup
	for _, f := range []string{rosterA, rosterB} {
		wg.Add(1)
		go func(f string) {
			defer wg.Done()
			r.install(f)
		}(f)
	}
	wg.Wait()
	if most != 1 {
		t.Errorf("%d installs ran at once", most)
	}
}

type runnerFunc func(ctx context.Context, unit string) error

func (f runnerFunc) RestartUnit(ctx context.Context, unit string) error { return f(ctx, unit) }

// TC-1299-24: only a compute serves roster.install.
func TestServesRole_TC1299_24(t *testing.T) {
	for _, role := range proto.AllRoles {
		if ServesRole(role) != (role == proto.RoleCompute) {
			t.Errorf("ServesRole(%s) = %v", role, ServesRole(role))
		}
	}
}

// TC-1299-39, TC-1299-24 (bus loss): an api that never sends leaves the file
// untouched through start, registration and reconnects, and the report is
// the record's when the guard exists, the file's without one, and empty with
// neither.
func TestStartAndReport_OldAPI_TC1299_39(t *testing.T) {
	t.Run("file and matching record", func(t *testing.T) {
		r := newRig(t, true)
		r.putFile(rosterA)
		r.writeRecord("applied", "ok", fp(rosterA))
		before := r.stat()
		r.h.Start(context.Background())
		for i := 0; i < 3; i++ { // the first registration and two reconnects
			if cr, g := r.h.Report(); cr != fp(rosterA) || g != "applied/ok" {
				t.Errorf("report = %q %q", cr, g)
			}
		}
		if r.stat() != before {
			t.Error("file touched")
		}
		if restarts, _ := r.counts(); restarts != 0 {
			t.Errorf("restarts = %d", restarts)
		}
	})
	t.Run("file and no guard unit", func(t *testing.T) {
		r := newRig(t, false)
		r.putFile(rosterA)
		before := r.stat()
		r.h.Start(context.Background())
		if cr, g := r.h.Report(); cr != fp(rosterA) || g != proto.SSHGuardAbsent {
			t.Errorf("report = %q %q", cr, g)
		}
		if r.stat() != before {
			t.Error("file touched")
		}
	})
	t.Run("neither", func(t *testing.T) {
		r := newRig(t, true)
		r.writeRecord("waiting", "missing", "-")
		r.h.Start(context.Background())
		if cr, g := r.h.Report(); cr != "" || g != "waiting/missing" {
			t.Errorf("report = %q %q", cr, g)
		}
		if _, err := os.Stat(r.path); !os.IsNotExist(err) {
			t.Error("a file appeared")
		}
	})
}

// TC-1299-40: a file whose fingerprint differs from the record's is
// re-applied at start, before the first registration; restarts that leave
// the mismatch give exactly two restarts and failed/drift.
func TestStart_Drift_TC1299_40(t *testing.T) {
	r := newRig(t, true)
	r.putFile(rosterA)
	r.writeRecord("applied", "ok", fp(rosterB))
	r.h.Start(context.Background())
	if restarts, _ := r.counts(); restarts != 1 {
		t.Errorf("restarts = %d, want 1", restarts)
	}
	if cr, g := r.h.Report(); cr != fp(rosterA) || g != "applied/ok" {
		t.Errorf("first registration = %q %q", cr, g)
	}

	for _, name := range []string{"runner fails", "record unchanged"} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, true)
			r.putFile(rosterA)
			r.writeRecord("applied", "ok", fp(rosterB))
			if name == "runner fails" {
				r.runErr = errors.New("exit status 1")
			} else {
				r.noApply = true
			}
			r.h.Start(context.Background())
			if restarts, _ := r.counts(); restarts != 2 {
				t.Errorf("restarts = %d, want 2", restarts)
			}
			if _, g := r.h.Report(); g != "failed/drift" {
				t.Errorf("sshGuard = %q", g)
			}
		})
	}
}

// TC-1299-43 (the agent half): a compute that cannot converge re-registers
// once with failed/<reason>; each later send (an event pass's or a refresh
// tick's) changes nothing it reports, restarts the guard at most twice and
// re-registers nothing; once the cause is gone, the next send applies and
// re-registers once, and a further send is a no-op.
func TestNoRedeliveryLoopAndRecovery_TC1299_43(t *testing.T) {
	for _, run := range []string{"write", "drift"} {
		t.Run(run, func(t *testing.T) {
			r := newRig(t, true)
			r.putFile(rosterB)
			r.writeRecord("applied", "ok", fp(rosterB))
			r.h.Report()
			if run == "write" {
				r.writeErr = syscall.ENOSPC
			} else {
				r.noApply = true
			}
			ack := r.install(rosterA)
			if ack.OK || ack.GuardReason != run {
				t.Fatalf("ack = %+v", ack)
			}
			if _, rereg := r.counts(); rereg != 1 {
				t.Fatalf("rereg = %d, want 1", rereg)
			}
			// The second event pass, one more outside event, and a refresh tick.
			for i := 0; i < 3; i++ {
				r.reset()
				if ack := r.install(rosterA); ack.OK {
					t.Fatalf("send %d acked OK", i)
				}
				restarts, rereg := r.counts()
				if rereg != 0 || restarts > 2 {
					t.Errorf("send %d: restarts=%d rereg=%d", i, restarts, rereg)
				}
			}
			// The cause is removed; the next refresh send recovers.
			r.reset()
			r.mu.Lock()
			r.writeErr, r.noApply = nil, false
			r.mu.Unlock()
			ack = r.install(rosterA)
			if !ack.OK || ack.GuardState != "applied" || ack.Fingerprint != fp(rosterA) {
				t.Fatalf("recovery ack = %+v", ack)
			}
			if cr, g := r.h.Report(); cr != fp(rosterA) || g != "applied/ok" {
				t.Errorf("report = %q %q", cr, g)
			}
			if _, rereg := r.counts(); rereg != 1 {
				t.Errorf("recovery rereg = %d, want 1", rereg)
			}
			// One more tick: no write, no restart, no rereg.
			r.reset()
			before := r.stat()
			r.install(rosterA)
			if restarts, rereg := r.counts(); restarts != 0 || rereg != 0 || r.stat() != before {
				t.Errorf("later tick: restarts=%d rereg=%d", restarts, rereg)
			}
		})
	}
}

func TestNew_RefusesMissingOptions(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Error("empty options accepted")
	}
	r := newRig(t, true)
	if _, err := New(Options{FilePath: r.path, UnitFile: r.unitFile, RecordPath: r.record, Runner: r,
		Write: r.write, Reregister: r.reregister, Log: slog.New(slog.NewTextHandler(r.logs, nil))}); err == nil {
		t.Error("options without RestartTimeout accepted")
	}
}

// F-1299-37: a guard restart that never ends is bounded. A runner that
// blocks until its ctx is done gives two bounded attempts and failed/drift,
// at start and on an install, and the handler's mutex is released, so the
// next install proceeds and applies.
func TestRestartTimeout_F1299_37(t *testing.T) {
	const bound = 20 * time.Millisecond
	r := newRig(t, true)
	r.h.restartTimeout = bound
	var mu sync.Mutex
	var blocked int
	r.h.runner = runnerFunc(func(ctx context.Context, unit string) error {
		mu.Lock()
		blocked++
		mu.Unlock()
		if _, ok := ctx.Deadline(); !ok {
			t.Error("restart ran with no deadline")
		}
		<-ctx.Done()
		return ctx.Err()
	})
	attempts := func() int {
		mu.Lock()
		defer mu.Unlock()
		n := blocked
		blocked = 0
		return n
	}
	within := func(name string, f func()) {
		t.Helper()
		done := make(chan struct{})
		go func() { defer close(done); f() }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatalf("%s did not return: the restart is unbounded", name)
		}
	}

	r.putFile(rosterA)
	r.writeRecord("applied", "ok", fp(rosterB))
	within("Start", func() { r.h.Start(context.Background()) })
	if n := attempts(); n != 2 {
		t.Errorf("start: %d restart attempts, want 2", n)
	}
	if _, g := r.h.Report(); g != "failed/drift" {
		t.Errorf("start: sshGuard = %q, want failed/drift", g)
	}
	if !strings.Contains(r.logs.String(), "did not finish within "+bound.String()) {
		t.Errorf("no timeout in the log:\n%s", r.logs.String())
	}

	// The guard last applied the file on disk; the install brings another.
	r.writeRecord("applied", "ok", fp(rosterA))
	var ack proto.RosterInstallAck
	within("Install", func() { ack = r.install(rosterB) })
	if n := attempts(); n != 2 {
		t.Errorf("install: %d restart attempts, want 2", n)
	}
	if ack.OK || ack.GuardReason != proto.SSHGuardReasonDrift {
		t.Errorf("install ack = %+v, want failed/drift", ack)
	}

	// The mutex is free: the next install runs, with a guard that applies.
	r.h.runner = r
	within("next Install", func() { ack = r.install(rosterA) })
	if !ack.OK || ack.GuardState != proto.SSHGuardApplied || ack.Fingerprint != fp(rosterA) {
		t.Errorf("next install ack = %+v", ack)
	}
}

func TestSystemctl(t *testing.T) {
	var got []string
	s := Systemctl{Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
		got = append([]string{name}, args...)
		return nil, nil
	}}
	if err := s.RestartUnit(context.Background(), GuardUnit); err != nil || strings.Join(got, " ") != "systemctl restart "+GuardUnit {
		t.Errorf("ran %v, err %v", got, err)
	}
	s.Run = func(context.Context, string, ...string) ([]byte, error) {
		return []byte("Job failed\n"), errors.New("exit status 1")
	}
	if err := s.RestartUnit(context.Background(), GuardUnit); err == nil || !strings.Contains(err.Error(), "Job failed") {
		t.Errorf("err = %v", err)
	}
	s.Run = func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("exit status 1") }
	if err := s.RestartUnit(context.Background(), GuardUnit); err == nil {
		t.Error("no error")
	}
}
