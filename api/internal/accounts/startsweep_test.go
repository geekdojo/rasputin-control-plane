package accounts

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// sweepCalls is the order the sweep's collaborators were called in.
type sweepCalls struct {
	mu    sync.Mutex
	calls []string
}

func (c *sweepCalls) add(s string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, s)
}

func (c *sweepCalls) all() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.calls)
}

type sweepCheck struct {
	name string
	log  *sweepCalls
	ok   bool
}

func (s *sweepCheck) CheckLocked(context.Context) bool { s.log.add(s.name); return s.ok }

type sweepGroups struct {
	log    *sweepCalls
	groups []Group
	err    error
	// cleared and clearErr are ClearNetworkGrant's answer; grants the
	// grants it was asked to clear (geekdojo/geekdojo-brain#1292).
	cleared  int
	clearErr error
	grants   []string
}

func (s *sweepGroups) Groups(context.Context) ([]Group, error) {
	s.log.add("groups")
	return s.groups, s.err
}

func (s *sweepGroups) ClearNetworkGrant(_ context.Context, grant string) (int, error) {
	s.log.add("network")
	s.grants = append(s.grants, grant)
	return s.cleared, s.clearErr
}

type sweepDes struct {
	log *sweepCalls
	n   int
	err error
}

func (s *sweepDes) Normalize(context.Context) (int, error) { s.log.add("normalize"); return s.n, s.err }

type sweepReady struct{ err error }

func (s *sweepReady) Ready(context.Context) error { return s.err }

// steppedNow is a clock that moves on by step at every read.
func steppedNow(start time.Time, step time.Duration) func() time.Time {
	var mu sync.Mutex
	at := start
	return func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		now := at
		at = at.Add(step)
		return now
	}
}

type sweepRig struct {
	calls   *sweepCalls
	console *sweepCheck
	groups  *sweepCheck
	users   *sweepGroups
	des     *sweepDes
	ready   *sweepReady
	lock    *lockCount
	record  *GroupRoles
	rec     *logkittest.Recorder
	sweep   *StartSweep
}

func newSweepRig(t *testing.T) *sweepRig {
	t.Helper()
	calls := &sweepCalls{}
	r := &sweepRig{calls: calls, console: &sweepCheck{name: "console_roles", log: calls, ok: true},
		groups: &sweepCheck{name: "group_roles", log: calls, ok: true}, users: &sweepGroups{log: calls},
		des: &sweepDes{log: calls}, ready: &sweepReady{}, lock: &lockCount{}}
	var err error
	if r.record, err = OpenGroupRoles(t.Context(), filepath.Join(t.TempDir(), "rasputin.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.record.Close() })
	log, rec := logkittest.New()
	r.rec = rec
	if r.sweep, err = NewStartSweep(StartSweepDeps{Lock: r.lock, ConsoleRoles: r.console, Groups: r.groups, Record: r.record,
		Users: r.users, Designations: r.des, Ready: r.ready, Now: steppedNow(time.Unix(1000, 0), 250*time.Millisecond), Log: log}); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *sweepRig) events(name string) []slog.Record {
	var out []slog.Record
	for _, rec := range r.rec.Records() {
		if ev, _ := logkittest.Attr(rec, "event"); ev == name {
			out = append(out, rec)
		}
	}
	return out
}

func TestNewStartSweep_RefusesNil(t *testing.T) {
	if _, err := NewStartSweep(StartSweepDeps{}); err == nil {
		t.Error("nil collaborators were accepted")
	}
	if _, err := NewSweepCheck(nil, slog.New(slog.DiscardHandler)); err == nil {
		t.Error("NewSweepCheck accepted no sweep")
	}
}

// TC-1287-29: before identity is ready a pass runs nothing and takes no
// lock; once ready the steps run in order under one hold of the lock, the
// sweep is done, its channel closed, and one INFO carries the counts and
// the run's duration from the injected clock, and no name. TC-1292-11:
// step 4 clears the retired gear-admin last, and its count is in the INFO.
func TestStartSweep_TC1287_29_Order(t *testing.T) {
	r := newSweepRig(t)
	r.ready.err = errors.New("not ready")
	_, _, changed := r.sweep.state()
	r.sweep.PassEnded(t.Context(), 1)
	if done, failed, _ := r.sweep.state(); done || failed != "" || r.lock.n.Load() != 0 || len(r.calls.all()) != 0 {
		t.Fatalf("not ready: done %v failed %q, lock %d, calls %v", done, failed, r.lock.n.Load(), r.calls.all())
	}
	r.ready.err = nil
	r.des.n = 2
	r.users.cleared = 3
	r.users.groups = []Group{{ID: "g1"}}
	r.sweep.PassEnded(t.Context(), 2)
	if got := r.calls.all(); !slices.Equal(got, []string{"console_roles", "group_roles", "groups", "normalize", "network"}) {
		t.Errorf("calls %v", got)
	}
	if !slices.Equal(r.users.grants, []string{"gear-admin"}) {
		t.Errorf("TC-1292-11 cleared %v, want gear-admin", r.users.grants)
	}
	if err := r.sweep.Gate(t.Context()); err != nil {
		t.Errorf("TC-1292-11 Gate = %v, want nil", err)
	}
	if done, failed, _ := r.sweep.state(); !done || failed != "" || r.lock.n.Load() != 1 {
		t.Errorf("done %v failed %q, lock %d", done, failed, r.lock.n.Load())
	}
	select {
	case <-changed:
	default:
		t.Error("changed was not closed")
	}
	recs := r.events("accounts.sweep.done")
	if len(recs) != 1 || recs[0].Level != slog.LevelInfo {
		t.Fatalf("%d done records", len(recs))
	}
	for k, want := range map[string]string{"designations_normalized": "2", "group_rows_pruned": "0", "network_grants_cleared": "3", "duration_ms": "250"} {
		if v, _ := logkittest.Attr(recs[0], k); v != want {
			t.Errorf("%s = %q, want %q", k, v, want)
		}
	}
	r.sweep.PassEnded(t.Context(), 3)
	if len(r.calls.all()) != 5 || r.lock.n.Load() != 1 {
		t.Error("a done sweep ran again")
	}
}

// TC-1287-30: each step failing in turn leaves the sweep not done, failed
// naming the step, and one WARN for the run of failures; the next good pass
// is done.
func TestStartSweep_TC1287_30_Failures(t *testing.T) {
	for _, c := range []struct {
		name, step, kind string
		break_           func(r *sweepRig)
	}{
		{"console roles", sweepStepConsoleRoles, "check", func(r *sweepRig) { r.console.ok = false }},
		{"group roles", sweepStepGroupRoles, "check", func(r *sweepRig) { r.groups.ok = false }},
		{"designations", sweepStepDesignations, "other", func(r *sweepRig) { r.des.err = errors.New("disk") }},
		// TC-1292-11: step 4's failure names network_grants.
		{"network grants", sweepStepNetwork, "other", func(r *sweepRig) { r.users.clearErr = errors.New("down") }},
	} {
		r := newSweepRig(t)
		c.break_(r)
		r.sweep.PassEnded(t.Context(), 1)
		r.sweep.PassEnded(t.Context(), 2)
		if done, failed, _ := r.sweep.state(); done || failed != c.step {
			t.Errorf("%s: done %v failed %q", c.name, done, failed)
		}
		recs := r.events("accounts.sweep.failed")
		if len(recs) != 1 || recs[0].Level != slog.LevelWarn {
			t.Fatalf("%s: %d failed records", c.name, len(recs))
		}
		if s, _ := logkittest.Attr(recs[0], "step"); s != c.step {
			t.Errorf("%s: step %v", c.name, s)
		}
		if k, _ := logkittest.Attr(recs[0], "err_kind"); k != c.kind {
			t.Errorf("%s: err_kind %v", c.name, k)
		}
		if c.step == sweepStepDesignations && slices.Contains(r.calls.all(), "network") {
			t.Error("TC-1292-11 step 4 ran after step 3 failed")
		}
		if err := r.sweep.Gate(t.Context()); !errors.Is(err, ErrAccountsUpdateFailed) {
			t.Errorf("%s: Gate = %v, want ErrAccountsUpdateFailed", c.name, err)
		}
		r.console.ok, r.groups.ok, r.des.err, r.users.clearErr = true, true, nil, nil
		r.sweep.PassEnded(t.Context(), 3)
		if done, failed, _ := r.sweep.state(); !done || failed != "" {
			t.Errorf("%s: after a good pass done %v failed %q", c.name, done, failed)
		}
	}
}

// TC-1287-31: a second sweep over a store the first left right writes
// nothing and reports zero rows.
func TestStartSweep_TC1287_31_SafeToRepeat(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "rasputin.db")
	d, err := OpenDesignations(t.Context(), db, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	if err := d.Designate(t.Context(), Designation{Sub: "s", ConsoleRole: "admin", Reason: ReasonReset}); err != nil {
		t.Fatal(err)
	}
	rec, err := d.GroupRoles(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.Set(t.Context(), "g1", []string{"operator", "r-aaaaaaaaaaaa"}); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		calls := &sweepCalls{}
		log, recs := logkittest.New()
		s, err := NewStartSweep(StartSweepDeps{Lock: &sync.Mutex{}, ConsoleRoles: &sweepCheck{log: calls, ok: true},
			Groups: &sweepCheck{log: calls, ok: true}, Record: rec, Users: &sweepGroups{log: calls, groups: []Group{{ID: "g1"}}},
			Designations: d, Ready: &sweepReady{}, Now: time.Now, Log: log})
		if err != nil {
			t.Fatal(err)
		}
		s.PassEnded(t.Context(), 1)
		var done *slog.Record
		for _, r := range recs.Records() {
			if ev, _ := logkittest.Attr(r, "event"); ev == "accounts.sweep.done" {
				done = &r
			}
		}
		if done == nil {
			t.Fatalf("run %d: not done", i)
		}
		n, _ := logkittest.Attr(*done, "designations_normalized")
		p, _ := logkittest.Attr(*done, "group_rows_pruned")
		c, _ := logkittest.Attr(*done, "network_grants_cleared")
		if i == 1 && (n != "0" || p != "0" || c != "0") {
			t.Errorf("the second run wrote %v designations, pruned %v rows", n, p)
		}
	}
	all, err := rec.All(t.Context())
	if err != nil || !slices.Equal(all["g1"], []string{"operator", "r-aaaaaaaaaaaa"}) {
		t.Errorf("the record %v (%v)", all, err)
	}
}

// TC-1287-32: the prune deletes the rows of a group the realm no longer
// lists, from both tables, and keeps a live group's; a failed list deletes
// nothing and fails group_roles.
func TestStartSweep_TC1287_32_Prune(t *testing.T) {
	r := newSweepRig(t)
	for id, roles := range map[string][]string{"g1": {"viewer", "r-aaaaaaaaaaaa"}, "g2": {"operator", "r-bbbbbbbbbbbb"}} {
		if err := r.record.Set(t.Context(), id, roles); err != nil {
			t.Fatal(err)
		}
	}
	r.users.err = errors.New("down")
	r.sweep.PassEnded(t.Context(), 1)
	if _, failed, _ := r.sweep.state(); failed != sweepStepGroupRoles {
		t.Errorf("a failed list: failed %q", failed)
	}
	if all, _ := r.record.All(t.Context()); len(all) != 2 {
		t.Errorf("a failed list deleted rows: %v", all)
	}
	r.users.err, r.users.groups = nil, []Group{{ID: "g1"}}
	r.sweep.PassEnded(t.Context(), 2)
	all, err := r.record.All(t.Context())
	if err != nil || len(all) != 1 || !slices.Equal(all["g1"], []string{"r-aaaaaaaaaaaa", "viewer"}) {
		t.Errorf("after the prune %v (%v)", all, err)
	}
	for _, table := range []string{"group_roles", "group_roles_ext"} {
		var n int
		if err := r.record.db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM `+table+` WHERE group_id = 'g2'`).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s holds %d rows of g2 (%v)", table, n, err)
		}
	}
	recs := r.events("accounts.sweep.done")
	if len(recs) != 1 {
		t.Fatal("not done")
	}
	if p, _ := logkittest.Attr(recs[0], "group_rows_pruned"); p != "2" {
		t.Errorf("group_rows_pruned %v", p)
	}
}

// recNext records the requests the gate let through.
type recNext struct{ n int }

func (r *recNext) Request(context.Context, authz.Submitter, string, RequestInput) (Answer, error) {
	r.n++
	return Answer{}, nil
}

func (r *recNext) RequestAll(context.Context, authz.Submitter, string, []RequestInput, string) (Answer, error) {
	r.n++
	return Answer{}, nil
}

// TC-1287-34: the gate's three closed states each have their own error,
// Next is not called while closed, and the value is destroyed; done passes
// through whatever identity's state.
func TestGatedRequests_TC1287_34(t *testing.T) {
	r := newSweepRig(t)
	next := &recNext{}
	g := GatedRequests{Next: next, Sweep: r.sweep}
	try := func(state string, want error, notUpdating bool) {
		t.Helper()
		v := secret.New([]byte("a value"))
		_, err := g.Request(t.Context(), adminSubmitter, "sid", RequestInput{Kind: KindSetRoles, Value: v})
		_, errAll := g.RequestAll(t.Context(), adminSubmitter, "sid", []RequestInput{{Kind: KindSetRoles}}, "")
		for _, e := range []error{err, errAll} {
			if !errors.Is(e, want) || (notUpdating && errors.Is(e, ErrAccountsUpdating)) {
				t.Errorf("%s: %v, want %v", state, e, want)
			}
		}
		if next.n != 0 {
			t.Errorf("%s: Next called %d times", state, next.n)
		}
		if len(v.Reveal()) != 0 {
			t.Errorf("%s: the value was not destroyed", state)
		}
	}
	try("running", ErrAccountsUpdating, false)
	r.ready.err = errors.New("down")
	try("running, identity not ready", ErrIdentityNotReady, true)
	try("running, identity not ready, as an outage", ErrIdentityUnavailable, true)
	r.ready.err = nil
	r.console.ok = false
	r.sweep.PassEnded(t.Context(), 1)
	try("failed", ErrAccountsUpdateFailed, true)
	r.ready.err = errors.New("down")
	try("failed, identity not ready", ErrIdentityNotReady, true)
	r.ready.err, r.console.ok = nil, true
	r.sweep.PassEnded(t.Context(), 2)
	r.ready.err = errors.New("down")
	if _, err := g.Request(t.Context(), adminSubmitter, "sid", RequestInput{}); err != nil {
		t.Errorf("done: %v", err)
	}
	if _, err := g.RequestAll(t.Context(), adminSubmitter, "sid", nil, ""); err != nil || next.n != 2 {
		t.Errorf("done: %v, Next %d", err, next.n)
	}
	if errors.Is(ErrAccountsUpdateFailed, ErrAccountsUpdating) || errors.Is(ErrIdentityNotReady, ErrAccountsUpdating) {
		t.Error("the closed states share an error")
	}
}

// TC-1287-36: the commit check answers done and failed at once, waits on
// the sweep's next outcome while it runs, with no timer, and answers no
// verdict when ctx ends first.
func TestSweepCheck_TC1287_36(t *testing.T) {
	r := newSweepRig(t)
	log, rec := logkittest.New()
	c, err := NewSweepCheck(r.sweep, log)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if ok, sentence, err := c.Pass(ctx, ctx, "n1", "j1", nil); err == nil || ok || sentence != "" {
		t.Errorf("cancelled: %v %q %v", ok, sentence, err)
	}
	type verdict struct {
		ok       bool
		sentence string
		err      error
	}
	got := make(chan verdict, 1)
	go func() {
		ok, s, err := c.Pass(t.Context(), t.Context(), "n1", "j1", nil)
		got <- verdict{ok, s, err}
	}()
	// While the sweep runs there is no verdict. The goroutine may not have
	// read the state yet; either way the verdict below is the failed one.
	select {
	case v := <-got:
		t.Fatalf("a verdict while running: %+v", v)
	default:
	}
	r.console.ok = false
	r.sweep.PassEnded(t.Context(), 1)
	v := <-got
	if v.ok || v.err != nil || v.sentence != "Rasputin couldn't finish updating accounts after the update, so it was rolled back." {
		t.Errorf("failed: %+v", v)
	}
	r.console.ok = true
	r.sweep.PassEnded(t.Context(), 2)
	if ok, s, err := c.Pass(t.Context(), t.Context(), "n1", "j1", nil); !ok || s != "" || err != nil {
		t.Errorf("done: %v %q %v", ok, s, err)
	}
	var events []string
	for _, r := range rec.Records() {
		ev, _ := logkittest.Attr(r, "event")
		events = append(events, ev)
	}
	if !slices.Equal(events, []string{"updater.self_update_accounts_bad", "updater.self_update_accounts_swept"}) {
		t.Errorf("events %v", events)
	}
	c.Committed(t.Context(), "n1")
	if strings.Contains(strings.Join(events, ","), "accounts.sweep") {
		t.Error("the check wrote the sweep's records")
	}
}

// TC-1292-11: while step 4 fails, the commit check rolls the update back,
// and the record names no account.
func TestStartSweep_TC1292_11_NetworkStepHoldsCommit(t *testing.T) {
	r := newSweepRig(t)
	r.users.clearErr = errors.New("down")
	c, err := NewSweepCheck(r.sweep, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	r.sweep.PassEnded(t.Context(), 1)
	if ok, s, err := c.Pass(t.Context(), t.Context(), "n1", "j1", nil); ok || err != nil ||
		s != "Rasputin couldn't finish updating accounts after the update, so it was rolled back." {
		t.Errorf("Pass = %v %q %v", ok, s, err)
	}
	for _, rec := range r.rec.Records() {
		rec.Attrs(func(a slog.Attr) bool {
			if a.Key == "sub" || a.Key == "account" || a.Key == "username" {
				t.Errorf("a record names an account: %s", a.Key)
			}
			return true
		})
	}
	r.users.clearErr = nil
	r.sweep.PassEnded(t.Context(), 2)
	if err := r.sweep.Gate(t.Context()); err != nil {
		t.Errorf("after a good pass Gate = %v", err)
	}
}
