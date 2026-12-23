package radius

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/lanaddr"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// TC-1042-06 (a), (b): disabled, the container is removed (or was never
// there) and every generation is deleted; nothing runs.
func TestConverge_Disabled(t *testing.T) {
	ctx := testCtx(t)
	r := newRig(t)
	if err := os.MkdirAll(filepath.Join(r.runDir, "0123456789abcdef"), 0o700); err != nil {
		t.Fatal(err)
	}
	r.docker.state = ContainerState{Exists: true, Running: true, Label: "old"}
	if err := r.conv.Converge(ctx); err != nil {
		t.Fatalf("Converge = %v", err)
	}
	if got := r.docker.Calls(); !slices.Equal(got, []string{"rm"}) {
		t.Errorf("calls = %v, want [rm]", got)
	}
	if g := r.generations(); len(g) != 0 {
		t.Errorf("generations left: %v", g)
	}
	// (b) no container: still no error and no run.
	if err := r.conv.Converge(ctx); err != nil {
		t.Fatalf("second Converge = %v", err)
	}
	if slices.Contains(r.docker.Calls(), "run") {
		t.Error("a disabled converge ran a container")
	}
}

// TC-1042-06 (d): a stale, stopped or missing container is replaced: render,
// rm, run, await, in that order; other generations are deleted; INFO
// outcome=recreated with generation, image and ports.
func TestConverge_Recreates(t *testing.T) {
	ctx := testCtx(t)
	for _, tc := range []struct {
		name  string
		state ContainerState
	}{
		{"missing", ContainerState{}},
		{"stopped", ContainerState{Exists: true, Running: false, Label: "x"}},
		{"stale label", ContainerState{Exists: true, Running: true, Label: "stale"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			r.enable()
			old := filepath.Join(r.runDir, "fedcba9876543210")
			if err := os.MkdirAll(r.runDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(old, 0o500); err != nil {
				t.Fatal(err)
			}
			r.docker.state = tc.state
			if err := r.conv.Converge(ctx); err != nil {
				t.Fatalf("Converge = %v", err)
			}
			if got := r.docker.Calls(); !slices.Equal(got, []string{"inspect", "network", "rm", "run", "await"}) {
				t.Errorf("calls = %v", got)
			}
			st := r.state()
			if st.Outcome != OutcomeOK || len(st.Hash) != 64 {
				t.Errorf("state = %+v, want ok with a hash", st)
			}
			if g := r.generations(); !slices.Equal(g, []string{st.Hash[:16]}) {
				t.Errorf("generations = %v, want only %s", g, st.Hash[:16])
			}
			logs := r.log.String()
			for _, want := range []string{"outcome=recreated", "generation=" + st.Hash[:16], "image=sha256:img1", "ports=192.168.1.10"} {
				if !strings.Contains(logs, want) {
					t.Errorf("log has no %q: %s", want, logs)
				}
			}
			if !slices.Contains(r.docker.lastArgs, GenerationLabel+"="+st.Hash) {
				t.Errorf("run args carry no label %s: %v", st.Hash, r.docker.lastArgs)
			}
		})
	}
}

// TC-1042-06 (c), TC-1042-18 (last row): a running container whose label is
// the hash is left alone: no rm and no run, DEBUG outcome=unchanged.
func TestConverge_Unchanged(t *testing.T) {
	ctx := testCtx(t)
	r := newRig(t)
	r.enable()
	if err := r.conv.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	r.docker.calls = nil
	if err := r.conv.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if got := r.docker.Calls(); !slices.Equal(got, []string{"inspect"}) {
		t.Errorf("calls = %v, want only the inspect", got)
	}
	if !strings.Contains(r.log.String(), "outcome=unchanged") {
		t.Errorf("no outcome=unchanged: %s", r.log.String())
	}
}

// TC-1042-06 (e): a failed resolve or render removes nothing: the old
// container and generation are untouched, outcome failed, ERROR with err.
func TestConverge_FailBeforeRemove(t *testing.T) {
	ctx := testCtx(t)
	for _, tc := range []struct {
		name string
		set  func(r *rig)
	}{
		{"resolve", func(r *rig) {
			r.resolve = func(context.Context) (string, string, error) { return "", "", errors.New("pull refused") }
		}},
		{"render", func(r *rig) { r.chown.calls, r.chown.failAt = nil, 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			r.enable()
			if err := r.conv.Converge(ctx); err != nil {
				t.Fatal(err)
			}
			first := r.state().Hash
			// A fact changes, so the next converge wants a new generation.
			r.lan = lanSnap("192.168.1.11")
			tc.set(r)
			r.docker.calls = nil
			if err := r.conv.Converge(ctx); err == nil {
				t.Fatal("Converge succeeded")
			}
			if c := r.docker.Calls(); slices.Contains(c, "rm") || slices.Contains(c, "run") {
				t.Errorf("calls = %v, want no rm and no run", c)
			}
			if !r.docker.state.Running || r.docker.state.Label != first {
				t.Errorf("old container touched: %+v", r.docker.state)
			}
			if g := r.generations(); !slices.Equal(g, []string{first[:16]}) {
				t.Errorf("generations = %v, want the old one alone", g)
			}
			if st := r.state(); st.Outcome != OutcomeFailed {
				t.Errorf("outcome = %q, want failed", st.Outcome)
			}
			if l := r.log.String(); !strings.Contains(l, "level=ERROR") || !strings.Contains(l, "err=") {
				t.Errorf("no ERROR with err: %s", l)
			}
		})
	}
}

// TC-1042-06 (f), (g): a failed run, or a log that ends before the ready
// line, records failed and raises the alert.
func TestConverge_RunOrReadyFails(t *testing.T) {
	ctx := testCtx(t)
	for _, tc := range []struct {
		name string
		set  func(d *fakeDocker)
	}{
		{"run", func(d *fakeDocker) { d.runErr = errors.New("mount source missing") }},
		{"ready", func(d *fakeDocker) { d.readyErr = errors.New("log ended") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			r.enable()
			tc.set(r.docker)
			if err := r.conv.Converge(ctx); err == nil {
				t.Fatal("Converge succeeded")
			}
			if st := r.state(); st.Outcome != OutcomeFailed || st.Reason != tc.name {
				t.Errorf("state = %+v, want failed/%s", st, tc.name)
			}
			if a := r.conv.Alerts(ctx, time.Now()); len(a) != 1 {
				t.Errorf("alerts = %v, want one", a)
			}
		})
	}
}

// TC-1042-06 (h): with no network-access CA the converge is refused with
// ca_absent, runs and removes nothing, and writes no CA file.
func TestConverge_CAAbsent(t *testing.T) {
	ctx := testCtx(t)
	r := newRig(t)
	if err := r.store.SetEnabled(ctx, true); err != nil {
		t.Fatal(err)
	}
	r.docker.state = ContainerState{Exists: true, Running: true, Label: "old"}
	if err := r.conv.Converge(ctx); err == nil {
		t.Fatal("Converge succeeded")
	}
	st := r.state()
	if st.Outcome != OutcomeRefused || st.Reason != reasonCAAbsent {
		t.Errorf("state = %+v, want refused/ca_absent", st)
	}
	if c := r.docker.Calls(); len(c) != 0 {
		t.Errorf("docker calls = %v, want none", c)
	}
	if _, err := os.Stat(r.trustDir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the trust dir was written: %v", err)
	}
	if !strings.Contains(r.log.String(), "level=ERROR") || !strings.Contains(r.log.String(), "reason=ca_absent") {
		t.Errorf("log: %s", r.log.String())
	}
}

// TC-1042-04 (converge half): no usable LAN IPv4 is refused with
// no_lan_ipv4 and a WARN, and runs no container.
func TestConverge_NoLANIPv4(t *testing.T) {
	ctx := testCtx(t)
	r := newRig(t)
	r.enable()
	r.lan = lanaddr.Snapshot{}
	if err := r.conv.Converge(ctx); err == nil {
		t.Fatal("Converge succeeded")
	}
	st := r.state()
	if st.Outcome != OutcomeRefused || st.Reason != reasonNoLANIPv4 {
		t.Errorf("state = %+v", st)
	}
	if l := r.log.String(); !strings.Contains(l, "level=WARN") || !strings.Contains(l, "reason=no_lan_ipv4") {
		t.Errorf("log: %s", l)
	}
	if slices.Contains(r.docker.Calls(), "run") {
		t.Error("a container ran")
	}
}

// TC-1042-06 (i): two converges at once run one after the other, and the
// second runs nothing.
func TestConverge_Serialised(t *testing.T) {
	ctx := testCtx(t)
	r := newRig(t)
	r.enable()
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range errs {
		wg.Add(1)
		go func() { defer wg.Done(); errs[i] = r.conv.Converge(ctx) }()
	}
	wg.Wait()
	if errs[0] != nil || errs[1] != nil {
		t.Fatalf("errors %v", errs)
	}
	runs := 0
	for _, c := range r.docker.Calls() {
		if c == "run" {
			runs++
		}
	}
	if runs != 1 {
		t.Errorf("runs = %d, want 1 (calls %v)", runs, r.docker.Calls())
	}
}

// TC-1042-07: the generation is written as <hash[:16]>.tmp and renamed; the
// directory is 0500 and its files 0400, every path chowned to Owner; a
// render that fails part way leaves no <hash[:16]> and the old generation
// intact.
func TestConverge_GenerationOnDisk(t *testing.T) {
	ctx := testCtx(t)
	r := newRig(t)
	r.enable()
	if err := r.conv.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	gen := filepath.Join(r.runDir, r.state().Hash[:16])
	var paths []string
	if err := filepath.WalkDir(gen, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		want := os.FileMode(0o400)
		if d.IsDir() {
			want = 0o500
		}
		if info.Mode().Perm() != want {
			t.Errorf("%s mode %o, want %o", p, info.Mode().Perm(), want)
		}
		paths = append(paths, strings.Replace(p, gen, gen+tmpSuffix, 1))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	slices.Sort(paths)
	chowned := append([]string(nil), r.chown.calls...)
	slices.Sort(chowned)
	if !slices.Equal(paths, chowned) {
		t.Errorf("chowned %v,\nwant every path of the .tmp generation %v", chowned, paths)
	}
	for _, want := range []string{"radiusd.conf", "secrets/status", "tls/server.key"} {
		if _, err := os.Stat(filepath.Join(gen, want)); err != nil {
			t.Errorf("generation has no %s: %v", want, err)
		}
	}
	if _, err := os.Stat(gen + tmpSuffix); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the .tmp is still there: %v", err)
	}

	// A failing write part way.
	first := r.state().Hash[:16]
	r.lan = lanSnap("192.168.1.12")
	r.chown.calls, r.chown.failAt = nil, 3
	if err := r.conv.Converge(ctx); err == nil {
		t.Fatal("Converge succeeded")
	}
	if g := r.generations(); !slices.Equal(g, []string{first}) {
		t.Errorf("generations = %v, want only the old %s (no new one, no .tmp)", g, first)
	}
	if _, err := os.Stat(filepath.Join(r.runDir, first, "radiusd.conf")); err != nil {
		t.Errorf("the old generation lost its files: %v", err)
	}
}

// TC-1042-08: the crit alert and its exact text.
func TestAlerts(t *testing.T) {
	ctx := testCtx(t)
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	want := func(t *testing.T, a []proto.Alert, n int) {
		t.Helper()
		if len(a) != n {
			t.Fatalf("alerts = %+v, want %d", a, n)
		}
		if n == 1 && (a[0].Title != "RADIUS is enabled but not running." || a[0].Severity != proto.AlertCrit || a[0].ID != AlertNotRunning || !a[0].Since.Equal(now)) {
			t.Errorf("alert = %+v", a[0])
		}
		if n == 1 {
			assertReaderDetail(t, a[0].Detail)
		}
	}
	r := newRig(t)
	want(t, r.conv.Alerts(ctx, now), 0) // disabled
	r.enable()
	want(t, r.conv.Alerts(ctx, now), 0) // nothing recorded yet
	// F-1042-45: every reason the converger records reads as a sentence in
	// the administrator's terms, and an unknown one falls back to a generic
	// sentence, never the code.
	retry := " To try again, turn Enable RADIUS off and on again in Accounts → SIGN-IN POLICY."
	details := []struct{ outcome, reason, detail string }{
		{OutcomeRefused, "ca_absent", "RADIUS has no certificate authority on the control plane. To create it, turn Enable RADIUS off and on again in Accounts → SIGN-IN POLICY."},
		{OutcomeRefused, "no_lan_ipv4", "RADIUS can't start because the control plane has no IPv4 address on its LAN. RADIUS starts by itself once the control plane has one."},
		{OutcomeFailed, "ca", "RADIUS couldn't read its certificate authority on the control plane." + retry},
		{OutcomeFailed, "leaf", "RADIUS couldn't issue its server certificate. Check that the control plane's clock is right, then turn Enable RADIUS off and on again in Accounts → SIGN-IN POLICY."},
		{OutcomeFailed, "image", "RADIUS couldn't find its server image on the control plane or download it. Check that the control plane can reach the internet, then turn Enable RADIUS off and on again in Accounts → SIGN-IN POLICY."},
		{OutcomeFailed, "devices", "RADIUS couldn't read the list of registered network devices." + retry},
		{OutcomeFailed, "args", "RADIUS couldn't prepare its server with the control plane's LAN addresses." + retry},
		{OutcomeFailed, "inspect", "RADIUS couldn't check its server container on the control plane." + retry},
		{OutcomeFailed, "render", "RADIUS couldn't write its server configuration on the control plane." + retry},
		{OutcomeFailed, "network", "RADIUS couldn't set up its container network on the control plane." + retry},
		{OutcomeFailed, "remove", "RADIUS couldn't remove its old server container to start the new one." + retry},
		{OutcomeFailed, "run", "RADIUS couldn't start its server container." + retry},
		{OutcomeFailed, "ready", "RADIUS's server container started but did not report that it was ready." + retry},
		{OutcomeFailed, "some_new_reason", "RADIUS couldn't apply its current settings." + retry},
		{OutcomeRefused, "", "RADIUS couldn't apply its current settings." + retry},
	}
	for _, d := range details {
		if err := r.store.RecordOutcome(ctx, "", d.outcome, d.reason); err != nil {
			t.Fatal(err)
		}
		a := r.conv.Alerts(ctx, now)
		want(t, a, 1)
		if a[0].Detail != d.detail {
			t.Errorf("reason %q: detail = %q, want %q", d.reason, a[0].Detail, d.detail)
		}
	}
	if err := r.conv.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	want(t, r.conv.Alerts(ctx, now), 0) // running with the label
	hash := r.state().Hash
	for _, s := range []ContainerState{{Exists: true, Running: false, Label: hash}, {}, {Exists: true, Running: true, Label: "other"}} {
		r.docker.state = s
		want(t, r.conv.Alerts(ctx, now), 1)
	}
	r.docker.state = ContainerState{Exists: true, Running: true, Label: hash}
	want(t, r.conv.Alerts(ctx, now), 0) // cleared
	r.docker.inspErr = errors.New("daemon down")
	want(t, r.conv.Alerts(ctx, now), 1)
	r.docker.inspErr = nil
	if err := r.store.SetEnabled(ctx, false); err != nil {
		t.Fatal(err)
	}
	r.docker.state = ContainerState{}
	want(t, r.conv.Alerts(ctx, now), 0) // disabled again
}

// assertReaderDetail fails when an alert detail carries a stored reason
// code or internal wording (F-1042-45). The codes that are not English words
// carry "_" or are "args"; the old form put any code in brackets.
func assertReaderDetail(t *testing.T, detail string) {
	t.Helper()
	if !strings.HasPrefix(detail, "RADIUS") && !strings.HasPrefix(detail, "The RADIUS") {
		t.Errorf("detail %q does not call it RADIUS", detail)
	}
	for _, bad := range []string{"converge", "(", "_", reasonCAAbsent, reasonNoLANIPv4, "args"} {
		if strings.Contains(strings.ToLower(detail), bad) {
			t.Errorf("detail %q contains %q", detail, bad)
		}
	}
}

// TC-1042-13 (converger half): a failed rm leaves enabled true and logs an
// ERROR; a success leaves no container, enabled false, the generations
// deleted and the CA and the other fields kept; a converge that starts while
// Disable holds the lock waits, then reads enabled false and runs nothing.
func TestDisable(t *testing.T) {
	ctx := testCtx(t)
	t.Run("rm fails", func(t *testing.T) {
		r := newRig(t)
		r.enable()
		r.docker.rmErr = errors.New("daemon down")
		if err := r.conv.Disable(ctx); err == nil {
			t.Fatal("Disable succeeded")
		}
		if !r.state().Enabled {
			t.Error("enabled cleared after a failed rm")
		}
		if !strings.Contains(r.log.String(), "level=ERROR") || !strings.Contains(r.log.String(), "err=") {
			t.Errorf("log: %s", r.log.String())
		}
	})
	t.Run("success, with a converge racing it", func(t *testing.T) {
		r := newRig(t)
		r.enable()
		if err := r.store.SetPasswordWiFi(ctx, true); err != nil {
			t.Fatal(err)
		}
		if err := r.conv.Converge(ctx); err != nil {
			t.Fatal(err)
		}
		r.docker.calls = nil
		started, done := make(chan struct{}), make(chan error, 1)
		r.docker.onRemove = func() {
			r.docker.onRemove = nil
			go func() { close(started); done <- r.conv.Converge(ctx) }()
			<-started
			// The converge is now blocked on the lock Disable holds.
		}
		if err := r.conv.Disable(ctx); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatalf("racing converge = %v", err)
		}
		calls := r.docker.Calls()
		if slices.Contains(calls, "run") {
			t.Errorf("calls = %v: the racing converge ran a container", calls)
		}
		if r.docker.state.Exists {
			t.Error("a container is left")
		}
		st := r.state()
		if st.Enabled || !st.PasswordWiFi {
			t.Errorf("state = %+v, want disabled with password Wi-Fi kept", st)
		}
		if g := r.generations(); len(g) != 0 {
			t.Errorf("generations left: %v", g)
		}
		for _, f := range []string{"network-ca.pem", "network-ca.key"} {
			if _, err := os.Stat(filepath.Join(r.trustDir, f)); err != nil {
				t.Errorf("%s gone: %v", f, err)
			}
		}
	})
}

// TC-1042-16: the status secret, a client secret and the leaf key reach no
// log record, no error and no docker argument, across successful and
// failing converges.
func TestConverge_SecretsNeverLeak(t *testing.T) {
	ctx := testCtx(t)
	r := newRig(t)
	r.enable()
	if err := r.conv.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	gen := filepath.Join(r.runDir, r.state().Hash[:16])
	status, err := os.ReadFile(filepath.Join(gen, StatusSecretFile))
	if err != nil {
		t.Fatal(err)
	}
	statusValue := strings.TrimSuffix(strings.TrimPrefix(string(status), `secret = "`), "\"\n")
	key, err := os.ReadFile(filepath.Join(r.leafDir, "leaf.key"))
	if err != nil {
		t.Fatal(err)
	}
	needles := []string{statusValue, "device-shared-secret-1", string(key)}
	var errs []string
	for _, fail := range []func(){
		func() { r.docker.runErr = errors.New("run refused") },
		func() { r.docker.runErr = nil; r.docker.readyErr = errors.New("log ended") },
		func() { r.chown.failAt = len(r.chown.calls) + 2 },
	} {
		fail()
		r.lan = lanSnap("192.168.1." + string(rune('3'+len(errs))))
		if err := r.conv.Converge(ctx); err != nil {
			errs = append(errs, err.Error())
		}
	}
	hay := r.log.String() + strings.Join(errs, "\n") + strings.Join(r.docker.lastArgs, " ")
	for _, n := range needles {
		if len(n) < 12 {
			t.Fatalf("needle too short: %q", n)
		}
		if strings.Contains(hay, n) {
			t.Errorf("a secret reached a log, an error or an argument")
		}
	}
}

// TC-1042-20: a previous release's database gains radius_state with enabled
// false, idempotently; the api-start converge then runs no container, logs
// no ERROR and raises no alert.
func TestUpgradeFromPreviousRelease(t *testing.T) {
	ctx := testCtx(t)
	path := filepath.Join(t.TempDir(), "rasputin.db")
	// The previous release's database: other tables, no radius_state.
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		s, err := OpenStore(ctx, path)
		if err != nil {
			t.Fatal(err)
		}
		st, err := s.Get(ctx)
		if err != nil || st.Enabled || st.PasswordWiFi || st.Outcome != "" || len(st.WiFiNames) != 0 {
			t.Errorf("state = %+v, %v; want off and empty", st, err)
		}
		_ = s.Close()
	}
	r := newRig(t)
	if err := r.conv.Converge(ctx); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(r.docker.Calls(), "run") || strings.Contains(r.log.String(), "level=ERROR") {
		t.Errorf("calls %v, log %s", r.docker.Calls(), r.log.String())
	}
	if a := r.conv.Alerts(ctx, time.Now()); len(a) != 0 {
		t.Errorf("alerts = %v", a)
	}
}
