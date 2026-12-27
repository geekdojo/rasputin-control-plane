package mesh

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/converge"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// The sign-in watch (geekdojo/geekdojo-brain#1035): TC-1035-11 to -14, over
// a fake coordinator.

// fakeCoord is a programmable coordinator. fact is what every read answers;
// a restart (RestartForSignIn, or SetSignInSecret with restartOnSet) moves
// StartedAt and, when afterRestart is set, the provider.
type fakeCoord struct {
	mu           sync.Mutex
	fact         SignInFact
	inspectErr   error
	probeErr     error
	setErr       error
	restartErr   error
	writes       int
	restarts     int
	probes       int
	sets         int
	stored       string
	restartOnSet bool
	afterRestart Provider
}

func (c *fakeCoord) ContainerStarted(context.Context) (bool, string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.fact.Running, c.fact.StartedAt, c.inspectErr
}

func (c *fakeCoord) SignInRendered() (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.fact.Rendered, nil
}

func (c *fakeCoord) SignInProbe(context.Context) (bool, Provider, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.probes++
	if c.probeErr != nil {
		return true, ProviderUnknown, c.probeErr
	}
	return c.fact.Healthy, c.fact.Provider, nil
}

func (c *fakeCoord) SignInFact(context.Context) (SignInFact, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.inspectErr != nil {
		return SignInFact{}, c.inspectErr
	}
	return c.fact, nil
}

func (c *fakeCoord) restartLocked() {
	c.restarts++
	c.fact.StartedAt = fmt.Sprintf("restart-%d", c.restarts)
	if c.afterRestart != ProviderUnknown {
		c.fact.Provider = c.afterRestart
	}
}

func (c *fakeCoord) SetSignInSecret(_ context.Context, v secret.Value) (bool, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sets++
	if c.setErr != nil {
		return false, false, c.setErr
	}
	if c.stored == string(v.Reveal()) {
		return false, false, nil
	}
	c.stored = string(v.Reveal())
	c.writes++
	c.fact.Rendered = true
	if c.restartOnSet {
		c.restartLocked()
		return true, true, nil
	}
	return true, false, nil
}

func (c *fakeCoord) RestartForSignIn(context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.restartErr != nil {
		return c.restartErr
	}
	c.restartLocked()
	return nil
}

func (c *fakeCoord) setFact(f SignInFact) {
	c.mu.Lock()
	c.fact = f
	c.mu.Unlock()
}

// fakeSecrets answers value, or err.
type fakeSecrets struct {
	value string
	err   error
	calls int
}

func (s *fakeSecrets) MeshClientSecret(context.Context) (secret.Value, error) {
	s.calls++
	if s.err != nil {
		return secret.Value{}, s.err
	}
	return secret.New([]byte(s.value)), nil
}

// fakeDoor is a programmable home door: nil while up, err otherwise, and
// the calls it answered.
type fakeDoor struct {
	mu    sync.Mutex
	err   error
	calls int
}

func (d *fakeDoor) Answers(context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls++
	return d.err
}

// errDoorDown is the fake door's not-answering error.
var errDoorDown = errors.New("the home door: GET https://sso-ci.local/realms/rasputin/.well-known/openid-configuration: connection refused")

// up sets whether the door answers.
func (d *fakeDoor) up(on bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.err = nil
	if !on {
		d.err = errDoorDown
	}
}

func (d *fakeDoor) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.calls
}

type watchRig struct {
	c    *fakeCoord
	sec  *fakeSecrets
	door *fakeDoor
	logs *captureHandler
	now  time.Time
	w    *SignInWatch
}

// newWatchRig is a watch over a fake coordinator at f and a fake door that
// answers.
func newWatchRig(t *testing.T, f SignInFact) *watchRig {
	t.Helper()
	r := &watchRig{c: &fakeCoord{fact: f}, sec: &fakeSecrets{value: fixtureSecret}, door: &fakeDoor{}, logs: &captureHandler{},
		now: time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)}
	w, err := NewSignInWatch(SignInWatchDeps{Coordinator: r.c, Secrets: r.sec, Door: r.door, Now: func() time.Time { return r.now }, Log: slog.New(r.logs)})
	if err != nil {
		t.Fatal(err)
	}
	r.w = w
	return r
}

func (r *watchRig) run(t *testing.T) (signInOutput, error) {
	t.Helper()
	raw, err := r.w.Workflow(time.Minute).Steps[0].Do(&jobs.StepCtx{Ctx: context.Background(), JobID: "job-1035"})
	var out signInOutput
	if err == nil {
		if jerr := json.Unmarshal(raw, &out); jerr != nil {
			t.Fatalf("the output %s: %v", raw, jerr)
		}
	}
	return out, err
}

// events are the captured records with event ev.
func (r *watchRig) events(ev string) []map[string]string {
	r.logs.mu.Lock()
	defer r.logs.mu.Unlock()
	var out []map[string]string
	for _, rec := range r.logs.recs {
		if rec["event"] == ev {
			out = append(out, rec)
		}
	}
	return out
}

var liveHealthy = SignInFact{Running: true, StartedAt: "s1", Rendered: true, Healthy: true, Provider: ProviderNotBuilt}

// TC-1035-11: Cond arms on running and healthy, keyed by StartedAt while no
// door generation exists; the watch's own restarts keep the previous key; a
// start it did not cause gives a new one; each move of the door from not
// answering to answering, seen while paused, appends |door:<gen>.
func TestSignInWatch_TC1035_11_Cond(t *testing.T) {
	ctx := context.Background()
	for _, f := range []SignInFact{
		{Running: false, StartedAt: "s0"},
		{Running: true, StartedAt: "s0", Rendered: true, Healthy: false},
	} {
		r := newWatchRig(t, f)
		r.w.Observe(ctx)
		if due, _, _, err := r.w.Cond(ctx); due || err != nil {
			t.Errorf("%+v: due %t err %v, want not due", f, due, err)
		}
	}
	// Paused, the door not answering: the key is StartedAt.
	r := newWatchRig(t, liveHealthy)
	r.door.up(false)
	r.w.Observe(ctx)
	due, _, key, err := r.w.Cond(ctx)
	if !due || err != nil || key != "s1" {
		t.Fatalf("running and healthy, door down: due %t key %q err %v, want due with key s1", due, key, err)
	}
	// Not paused (built), the door answering: no generation, key StartedAt.
	b := liveHealthy
	b.Provider = ProviderBuilt
	rb := newWatchRig(t, b)
	rb.w.Observe(ctx)
	if _, _, key, _ := rb.w.Cond(ctx); key != "s1" {
		t.Errorf("a built reading: key %q, want s1", key)
	}
	// The door moves to answering while paused: |door:1.
	r.door.up(true)
	r.w.Observe(ctx)
	if _, _, key, _ := r.w.Cond(ctx); key != "s1|door:1" {
		t.Errorf("after the door's first answer the key is %q, want s1|door:1", key)
	}
	// Answering again with no move between: unchanged.
	r.w.Observe(ctx)
	if _, _, key, _ := r.w.Cond(ctx); key != "s1|door:1" {
		t.Errorf("after a second answer the key is %q, want s1|door:1", key)
	}
	// Down, then up again: |door:2.
	r.door.up(false)
	r.w.Observe(ctx)
	r.door.up(true)
	r.w.Observe(ctx)
	if _, _, key, _ := r.w.Cond(ctx); key != "s1|door:2" {
		t.Errorf("after the door's second move the key is %q, want s1|door:2", key)
	}
	// The job's own restart (RestartForSignIn) keeps the key.
	r.c.afterRestart = ProviderBuilt
	if out, err := r.run(t); err != nil || !out.Restarted {
		t.Fatalf("out %+v err %v, want a restart", out, err)
	}
	r.w.Observe(ctx)
	if _, _, key, _ := r.w.Cond(ctx); key != "s1|door:2" {
		t.Errorf("after the watch's own restart the key is %q, want s1|door:2", key)
	}
	// So does a restart from the secret's write.
	r2 := newWatchRig(t, SignInFact{Running: true, StartedAt: "s1", Healthy: true, Provider: ProviderNotBuilt})
	r2.c.restartOnSet, r2.c.afterRestart = true, ProviderBuilt
	r2.w.Observe(ctx)
	_, _, _, _ = r2.w.Cond(ctx)
	if _, err := r2.run(t); err != nil {
		t.Fatal(err)
	}
	r2.w.Observe(ctx)
	if _, _, key, _ := r2.w.Cond(ctx); key != "s1" {
		t.Errorf("after the secret write's restart the key is %q, want s1", key)
	}
	// A start the watch did not cause gives a new base key.
	r.c.setFact(SignInFact{Running: true, StartedAt: "outside", Rendered: true, Healthy: true, Provider: ProviderBuilt})
	r.w.Observe(ctx)
	if _, _, key, _ := r.w.Cond(ctx); key != "outside|door:2" {
		t.Errorf("after an outside start the key is %q, want outside|door:2", key)
	}
}

// TC-1035-12: the workflow's restart decisions, (a) to (e). The step never
// asks the door itself; it reads what the last Observe saw.
func TestSignInWorkflow_TC1035_12_Decisions(t *testing.T) {
	ctx := context.Background()
	t.Run("a: not built, door seen answering, secret unchanged: one restart, live", func(t *testing.T) {
		r := newWatchRig(t, liveHealthy)
		r.c.stored, r.c.afterRestart = fixtureSecret, ProviderBuilt
		r.w.Observe(ctx)
		before := r.door.count()
		raw, err := r.w.Workflow(time.Minute).Steps[0].Do(&jobs.StepCtx{Ctx: ctx, JobID: "job-1035"})
		if err != nil || r.c.restarts != 1 {
			t.Fatalf("err %v restarts %d", err, r.c.restarts)
		}
		var out signInOutput
		if err := json.Unmarshal(raw, &out); err != nil || out != (signInOutput{Secret: "unchanged", Restarted: true, Live: true, StartedAt: "restart-1"}) {
			t.Errorf("out %+v (%v)", out, err)
		}
		if strings.Contains(string(raw), "waiting") {
			t.Errorf("the output %s carries a waiting key", raw)
		}
		if n := r.door.count() - before; n != 0 {
			t.Errorf("the step asked the door %d times, want none", n)
		}
	})
	t.Run("b: built: no restart", func(t *testing.T) {
		f := liveHealthy
		f.Provider = ProviderBuilt
		r := newWatchRig(t, f)
		r.c.stored = fixtureSecret
		r.w.Observe(ctx)
		out, err := r.run(t)
		if err != nil || r.c.restarts != 0 || out != (signInOutput{Secret: "unchanged", Restarted: false, Live: true, StartedAt: "s1"}) {
			t.Errorf("out %+v err %v restarts %d", out, err, r.c.restarts)
		}
		if n := r.door.count(); n != 0 {
			t.Errorf("the door was asked %d times, want none", n)
		}
	})
	t.Run("c: the write restarted with the door down, still not built: no second restart", func(t *testing.T) {
		r := newWatchRig(t, SignInFact{Running: true, StartedAt: "s1", Healthy: true, Provider: ProviderNotBuilt})
		r.c.restartOnSet = true
		r.door.up(false)
		r.w.Observe(ctx)
		out, err := r.run(t)
		if err != nil || r.c.restarts != 1 || r.c.writes != 1 || out != (signInOutput{Secret: "written", Restarted: true, Live: false, StartedAt: "restart-1"}) {
			t.Errorf("out %+v err %v restarts %d writes %d, want the write's one restart and no more", out, err, r.c.restarts, r.c.writes)
		}
		if n := r.door.count(); n != 0 {
			t.Errorf("the door was asked %d times, want none (the reading was not rendered)", n)
		}
	})
	t.Run("d: door seen answering, still not built after the one restart", func(t *testing.T) {
		r := newWatchRig(t, liveHealthy)
		r.c.stored = fixtureSecret
		r.w.Observe(ctx)
		before := r.door.count()
		out, err := r.run(t)
		if err != nil || r.c.restarts != 1 || out.Live || !out.Restarted {
			t.Errorf("out %+v err %v restarts %d, want success, one restart, live false", out, err, r.c.restarts)
		}
		recs := r.events("mesh.signin_still_paused")
		if len(recs) != 1 || recs[0]["level"] != "ERROR" || recs[0]["job_id"] != "job-1035" {
			t.Errorf("still-paused records %v, want one ERROR with the job id", recs)
		}
		if n := r.door.count() - before; n != 0 {
			t.Errorf("the step asked the door %d times, want none", n)
		}
	})
	t.Run("e: door seen not answering: no restart, waiting", func(t *testing.T) {
		r := newWatchRig(t, liveHealthy)
		r.c.stored = fixtureSecret
		r.door.up(false)
		r.w.Observe(ctx)
		before := r.door.count()
		out, err := r.run(t)
		if err != nil || r.c.restarts != 0 || out != (signInOutput{Secret: "unchanged", Restarted: false, Live: false, StartedAt: "s1", Waiting: "the home door"}) {
			t.Errorf("out %+v err %v restarts %d", out, err, r.c.restarts)
		}
		recs := r.events("mesh.signin_waiting_for_door")
		if len(recs) != 1 || recs[0]["level"] != "INFO" || recs[0]["job_id"] != "job-1035" || recs[0]["started_at"] != "s1" ||
			recs[0]["err"] != errDoorDown.Error() {
			t.Errorf("waiting records %v, want one INFO with job_id, started_at and the probe's err", recs)
		}
		if n := r.door.count() - before; n != 0 {
			t.Errorf("the step asked the door %d times, want none", n)
		}
	})
}

// TC-1035-13: the failure paths. A secret source failure fails the step,
// writes nothing, restarts nothing and logs one ERROR with the job id and
// the class, never the value. A write failure logs its path and error. A
// restart failure fails the step.
func TestSignInWorkflow_TC1035_13_Failures(t *testing.T) {
	for _, tc := range []struct {
		name, class string
		err         error
	}{
		{"client missing", "client_missing", fmt.Errorf("lookup: %w", ErrSignInClientMissing)},
		{"admin 5xx", "admin_call", errors.New("idclient: admin: the identity service is unreachable")},
		{"empty value", "empty", ErrSignInSecretEmpty},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newWatchRig(t, liveHealthy)
			r.sec.err = tc.err
			if _, err := r.run(t); err == nil {
				t.Fatal("the step succeeded")
			}
			if r.c.sets != 0 || r.c.restarts != 0 {
				t.Errorf("sets %d restarts %d, want none", r.c.sets, r.c.restarts)
			}
			recs := r.events("mesh.signin_secret_unavailable")
			if len(recs) != 1 || recs[0]["level"] != "ERROR" || recs[0]["job_id"] != "job-1035" || recs[0]["class"] != tc.class {
				t.Errorf("records %v, want one ERROR with job_id and class %s", recs, tc.class)
			}
			for _, rec := range r.logs.recs {
				for _, v := range rec {
					if strings.Contains(v, fixtureSecret) {
						t.Errorf("a record carries the value: %v", rec)
					}
				}
			}
		})
	}
	t.Run("write failure", func(t *testing.T) {
		r := newWatchRig(t, liveHealthy)
		r.c.setErr = &SecretWriteError{Path: "/state/oidc/client_secret", Err: errors.New("read-only file system")}
		if _, err := r.run(t); err == nil {
			t.Fatal("the step succeeded")
		}
		recs := r.events("mesh.signin_secret_write")
		if len(recs) != 1 || recs[0]["level"] != "ERROR" || recs[0]["path"] != "/state/oidc/client_secret" || recs[0]["err"] != "read-only file system" {
			t.Errorf("records %v, want one ERROR with path and err", recs)
		}
		if r.c.restarts != 0 {
			t.Errorf("%d restarts, want none", r.c.restarts)
		}
	})
	t.Run("restart failure", func(t *testing.T) {
		r := newWatchRig(t, liveHealthy)
		r.c.stored, r.c.restartErr = fixtureSecret, errors.New("docker restart: exit status 1")
		r.w.Observe(context.Background()) // the door seen answering, so the step restarts
		if _, err := r.run(t); err == nil {
			t.Fatal("the step succeeded")
		}
	})
}

// TC-1035-14 (the watch's half): the paused warning rises on a running,
// rendered, healthy, not-built reading with Since from the injected clock,
// clears on built, on not rendered and on not running, and an unknown
// reading leaves it as it was.
func TestSignInWatch_TC1035_14_PausedWarning(t *testing.T) {
	ctx := context.Background()
	raised := func(r *watchRig) bool { return len(r.w.Alerts(ctx, time.Time{})) == 1 }
	r := newWatchRig(t, liveHealthy)
	r.w.Observe(ctx)
	as := r.w.Alerts(ctx, time.Time{})
	if len(as) != 1 || as[0].ID != SignInPausedAlertID || as[0].Title != "Adding devices by signing in is paused until the private network's coordinator restarts." ||
		as[0].Severity != "warn" || !as[0].Since.Equal(r.now) || !strings.Contains(as[0].Detail, "before the home door answered") {
		t.Fatalf("alerts %+v, want the paused warning since %v naming the home door", as, r.now)
	}
	// Unknown: unchanged (raised stays raised).
	r.c.mu.Lock()
	r.c.fact.StartedAt, r.c.probeErr = "s2", errors.New("the sign-in route answered 500")
	r.c.mu.Unlock()
	r.now = r.now.Add(time.Hour)
	r.w.Observe(ctx)
	if as := r.w.Alerts(ctx, time.Time{}); len(as) != 1 || !as[0].Since.Equal(r.now.Add(-time.Hour)) {
		t.Errorf("after an unknown reading: %+v, want the warning unchanged", as)
	}
	r.c.mu.Lock()
	r.c.probeErr = nil
	r.c.mu.Unlock()
	for _, clear := range []struct {
		name string
		f    SignInFact
	}{
		{"built", SignInFact{Running: true, StartedAt: "b", Rendered: true, Healthy: true, Provider: ProviderBuilt}},
		{"not rendered", SignInFact{Running: true, StartedAt: "n", Rendered: false, Healthy: true, Provider: ProviderNotBuilt}},
		{"not running", SignInFact{Running: false, StartedAt: "x"}},
	} {
		r.c.setFact(liveHealthy)
		r.c.mu.Lock()
		r.c.fact.StartedAt = "raise-" + clear.name
		r.c.mu.Unlock()
		r.w.Observe(ctx)
		if !raised(r) {
			t.Fatalf("%s: the warning did not rise first", clear.name)
		}
		r.c.setFact(clear.f)
		r.w.Observe(ctx)
		if raised(r) {
			t.Errorf("%s: the warning did not clear", clear.name)
		}
		// Unknown while clear: still clear.
		r.c.mu.Lock()
		r.c.inspectErr = errors.New("daemon down")
		r.c.mu.Unlock()
		r.w.Observe(ctx)
		if raised(r) {
			t.Errorf("%s: an unknown reading raised the warning", clear.name)
		}
		r.c.mu.Lock()
		r.c.inspectErr = nil
		r.c.mu.Unlock()
	}
}

// TC-1035-16 (the constructor's half): NewSignInWatch refuses each nil
// collaborator, the door included.
func TestNewSignInWatch_TC1035_16_RefusesNil(t *testing.T) {
	ok := SignInWatchDeps{Coordinator: &fakeCoord{}, Secrets: &fakeSecrets{}, Door: &fakeDoor{}, Now: time.Now, Log: discardLog()}
	for name, edit := range map[string]func(*SignInWatchDeps){
		"Coordinator": func(d *SignInWatchDeps) { d.Coordinator = nil },
		"Secrets":     func(d *SignInWatchDeps) { d.Secrets = nil },
		"Door":        func(d *SignInWatchDeps) { d.Door = nil },
		"Now":         func(d *SignInWatchDeps) { d.Now = nil },
		"Log":         func(d *SignInWatchDeps) { d.Log = nil },
	} {
		d := ok
		edit(&d)
		if w, err := NewSignInWatch(d); err == nil || w != nil || !strings.Contains(err.Error(), name) {
			t.Errorf("nil %s: %v, %v", name, w, err)
		}
	}
	if _, err := NewSignInWatch(ok); err != nil {
		t.Errorf("a complete watch is refused: %v", err)
	}
}

// alwaysReady is an identity service that is always ready.
type alwaysReady struct{}

func (alwaysReady) Ready(context.Context) error { return nil }

// jobLedger records each submitted job and answers the newest.
type jobLedger struct{ ids []string }

func (l *jobLedger) ListJobsByKind(_ context.Context, kind string, limit int) ([]*jobs.Job, error) {
	if len(l.ids) == 0 || limit < 1 {
		return nil, nil
	}
	return []*jobs.Job{{ID: l.ids[len(l.ids)-1], Kind: kind}}, nil
}

// schedRig is the scheduler's step over a watch and the real trigger:
// Observe, then Due, and the job run when due.
type schedRig struct {
	*watchRig
	trig   *converge.Trigger
	ledger *jobLedger
	outs   []signInOutput
}

func newSchedRig(t *testing.T, f SignInFact) *schedRig {
	t.Helper()
	r := &schedRig{watchRig: newWatchRig(t, f), ledger: &jobLedger{}}
	trig, err := converge.NewTrigger(converge.TriggerDeps{Kind: SignInKind, Ready: alwaysReady{}, Ledger: r.ledger,
		Cond: r.w.Cond, CondErrLevel: slog.LevelWarn, Log: slog.New(r.logs)})
	if err != nil {
		t.Fatal(err)
	}
	r.trig = trig
	return r
}

// check is one scheduler check: whether it was due, and the job's output
// when it was.
func (r *schedRig) check(t *testing.T) bool {
	t.Helper()
	ctx := context.Background()
	r.w.Observe(ctx)
	due, _ := r.trig.Due(ctx)
	if !due {
		return false
	}
	id := fmt.Sprintf("job-%d", len(r.ledger.ids)+1)
	r.ledger.ids = append(r.ledger.ids, id)
	raw, err := r.w.Workflow(time.Minute).Steps[0].Do(&jobs.StepCtx{Ctx: ctx, JobID: id})
	if err != nil {
		t.Fatalf("%s: %v", id, err)
	}
	var out signInOutput
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("%s: the output %s: %v", id, raw, err)
	}
	r.outs = append(r.outs, out)
	return true
}

func (r *schedRig) paused() bool { return len(r.w.Alerts(context.Background(), time.Time{})) == 1 }

// TC-1035-34: the regression order of the 2026-12-27 bench defect. Converge
// runs before the home door answers: the job waits and restarts nothing;
// later checks are not due; the door's first answer re-arms the trigger and
// its job restarts exactly once; nothing is due after it. A restart that
// still builds nothing is re-armed only by the door going away and coming
// back.
func TestSignInWatch_TC1035_34_ConvergeBeforeDoor(t *testing.T) {
	s0 := SignInFact{Running: true, StartedAt: "S0", Rendered: true, Healthy: true, Provider: ProviderNotBuilt}
	setup := func(t *testing.T, after Provider) *schedRig {
		r := newSchedRig(t, s0)
		r.c.stored, r.c.afterRestart = fixtureSecret, after
		r.door.up(false)
		// Step 1: due once; the job waits on the door.
		if !r.check(t) {
			t.Fatal("step 1: the first check is not due")
		}
		if r.c.restarts != 0 || r.outs[0] != (signInOutput{Secret: "unchanged", Restarted: false, Live: false, StartedAt: "S0", Waiting: "the home door"}) {
			t.Fatalf("step 1: restarts %d out %+v, want no restart and waiting on the home door", r.c.restarts, r.outs[0])
		}
		if recs := r.events("mesh.signin_waiting_for_door"); len(recs) != 1 || recs[0]["level"] != "INFO" {
			t.Errorf("step 1: waiting records %v, want one INFO", recs)
		}
		if !r.paused() {
			t.Error("step 1: the paused warning is not raised")
		}
		// Step 2: three more checks with the door down.
		for i := range 3 {
			if r.check(t) {
				t.Fatalf("step 2: check %d is due", i+1)
			}
		}
		if r.c.restarts != 0 || r.c.probes != 1 || r.door.count() != 4 {
			t.Fatalf("step 2: restarts %d, SignInProbe %d, door %d; want 0, 1, 4", r.c.restarts, r.c.probes, r.door.count())
		}
		// Step 3: the door answers.
		r.door.up(true)
		if !r.check(t) {
			t.Fatal("step 3: the check after the door's answer is not due")
		}
		recs := r.events("mesh.signin_door_answers")
		if len(recs) != 1 || recs[0]["level"] != "INFO" || recs[0]["started_at"] != "S0" {
			t.Errorf("step 3: door records %v, want one INFO with started_at S0", recs)
		}
		if r.c.restarts != 1 {
			t.Fatalf("step 3: %d restarts, want 1", r.c.restarts)
		}
		return r
	}
	t.Run("the restart builds the provider", func(t *testing.T) {
		r := setup(t, ProviderBuilt)
		if out := r.outs[1]; out != (signInOutput{Secret: "unchanged", Restarted: true, Live: true, StartedAt: "restart-1"}) {
			t.Errorf("step 3: out %+v, want restarted and live", out)
		}
		if r.paused() {
			t.Error("step 3: the paused warning is still raised")
		}
		// Step 4: nothing more is due, and the door is not asked.
		calls := r.door.count()
		for i := range 3 {
			if r.check(t) {
				t.Fatalf("step 4: check %d is due", i+1)
			}
		}
		if r.c.restarts != 1 || r.door.count() != calls || len(r.ledger.ids) != 2 {
			t.Errorf("step 4: restarts %d, door calls %d (was %d), jobs %v; want 1 restart, no door call, two jobs",
				r.c.restarts, r.door.count(), calls, r.ledger.ids)
		}
	})
	t.Run("the restart still builds nothing", func(t *testing.T) {
		r := setup(t, ProviderNotBuilt)
		if out := r.outs[1]; !out.Restarted || out.Live {
			t.Errorf("step 3: out %+v, want restarted and not live", out)
		}
		if recs := r.events("mesh.signin_still_paused"); len(recs) != 1 || recs[0]["level"] != "ERROR" {
			t.Errorf("still-paused records %v, want one ERROR", recs)
		}
		for i := range 3 {
			if r.check(t) {
				t.Fatalf("door still answering: check %d is due", i+1)
			}
		}
		if r.c.restarts != 1 {
			t.Fatalf("door still answering: %d restarts, want 1", r.c.restarts)
		}
		r.door.up(false)
		if r.check(t) {
			t.Fatal("the door down: the check is due")
		}
		r.door.up(true)
		if !r.check(t) {
			t.Fatal("the door back: the check is not due")
		}
		for range 3 {
			r.check(t)
		}
		if r.c.restarts != 2 {
			t.Errorf("after the door went away and came back: %d restarts, want exactly 2", r.c.restarts)
		}
	})
}

// TC-1035-37: the door is asked only while sign-in is paused, once per
// Observe (the fast path included). A door that does not answer writes no
// record, and its error is the one the waiting record names; the first answer
// after none writes one INFO, and no other move writes one.
func TestSignInWatch_TC1035_37_DoorOnlyWhilePaused(t *testing.T) {
	ctx := context.Background()
	built, notRendered, unhealthy := liveHealthy, liveHealthy, liveHealthy
	built.Provider, notRendered.Rendered, unhealthy.Healthy = ProviderBuilt, false, false
	for _, tc := range []struct {
		name string
		f    SignInFact
		edit func(*fakeCoord)
	}{
		{"built", built, nil},
		{"not rendered", notRendered, nil},
		{"not running", SignInFact{Running: false, StartedAt: "s1"}, nil},
		{"unhealthy", unhealthy, nil},
		{"inspect error", liveHealthy, func(c *fakeCoord) { c.inspectErr = errors.New("daemon down") }},
		{"500 on the route", liveHealthy, func(c *fakeCoord) { c.probeErr = errors.New("the sign-in route answered 500") }},
	} {
		r := newWatchRig(t, tc.f)
		if tc.edit != nil {
			tc.edit(r.c)
		}
		r.w.Observe(ctx)
		r.w.Observe(ctx)
		if n := r.door.count(); n != 0 {
			t.Errorf("%s: the door was asked %d times, want none", tc.name, n)
		}
	}
	r := newWatchRig(t, liveHealthy)
	r.c.stored = fixtureSecret
	r.door.up(false)
	r.w.Observe(ctx)
	r.w.Observe(ctx) // the fast path
	if n := r.door.count(); n != 2 {
		t.Errorf("paused: the door was asked %d times in two Observes, want 2", n)
	}
	if len(r.logs.recs) != 0 {
		t.Errorf("a door that does not answer wrote records %v", r.logs.recs)
	}
	if _, err := r.run(t); err != nil {
		t.Fatal(err)
	}
	if recs := r.events("mesh.signin_waiting_for_door"); len(recs) != 1 || recs[0]["err"] != errDoorDown.Error() {
		t.Errorf("waiting records %v, want the door's error as err", recs)
	}
	r.door.up(true)
	r.w.Observe(ctx)
	recs := r.events("mesh.signin_door_answers")
	if len(recs) != 1 || recs[0]["level"] != "INFO" || recs[0]["started_at"] != "s1" {
		t.Errorf("first answer: records %v, want one INFO with started_at s1", recs)
	}
	r.w.Observe(ctx)
	r.door.up(false)
	r.w.Observe(ctx)
	if n := len(r.events("mesh.signin_door_answers")); n != 1 {
		t.Errorf("a second answer and a later miss wrote %d door records in all, want 1", n)
	}
}
