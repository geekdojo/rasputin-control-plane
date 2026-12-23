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

type watchRig struct {
	c    *fakeCoord
	sec  *fakeSecrets
	logs *captureHandler
	now  time.Time
	w    *SignInWatch
}

func newWatchRig(t *testing.T, f SignInFact) *watchRig {
	t.Helper()
	r := &watchRig{c: &fakeCoord{fact: f}, sec: &fakeSecrets{value: fixtureSecret}, logs: &captureHandler{},
		now: time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)}
	w, err := NewSignInWatch(SignInWatchDeps{Coordinator: r.c, Secrets: r.sec, Now: func() time.Time { return r.now }, Log: slog.New(r.logs)})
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

// TC-1035-11: Cond arms on running and healthy, keyed by StartedAt; the
// watch's own restarts keep the previous key; a start it did not cause
// gives a new one.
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
	r := newWatchRig(t, liveHealthy)
	r.w.Observe(ctx)
	due, _, key, err := r.w.Cond(ctx)
	if !due || err != nil || key != "s1" {
		t.Fatalf("running and healthy: due %t key %q err %v, want due with key s1", due, key, err)
	}
	// The job's own restart (RestartForSignIn) keeps the key.
	r.c.afterRestart = ProviderBuilt
	if _, err := r.run(t); err != nil {
		t.Fatal(err)
	}
	r.w.Observe(ctx)
	if _, _, key, _ := r.w.Cond(ctx); key != "s1" {
		t.Errorf("after the watch's own restart the key is %q, want s1", key)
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
	// A start the watch did not cause gives a new key.
	r.c.setFact(SignInFact{Running: true, StartedAt: "outside", Rendered: true, Healthy: true, Provider: ProviderBuilt})
	r.w.Observe(ctx)
	if _, _, key, _ := r.w.Cond(ctx); key != "outside" {
		t.Errorf("after an outside start the key is %q, want outside", key)
	}
}

// TC-1035-12: the workflow's restart decisions, (a) to (d).
func TestSignInWorkflow_TC1035_12_Decisions(t *testing.T) {
	t.Run("a: not built, secret unchanged: one restart, live", func(t *testing.T) {
		r := newWatchRig(t, liveHealthy)
		r.c.stored, r.c.afterRestart = fixtureSecret, ProviderBuilt
		out, err := r.run(t)
		if err != nil || r.c.restarts != 1 || out != (signInOutput{Secret: "unchanged", Restarted: true, Live: true, StartedAt: "restart-1"}) {
			t.Errorf("out %+v err %v restarts %d", out, err, r.c.restarts)
		}
	})
	t.Run("b: built: no restart", func(t *testing.T) {
		f := liveHealthy
		f.Provider = ProviderBuilt
		r := newWatchRig(t, f)
		r.c.stored = fixtureSecret
		out, err := r.run(t)
		if err != nil || r.c.restarts != 0 || out != (signInOutput{Secret: "unchanged", Restarted: false, Live: true, StartedAt: "s1"}) {
			t.Errorf("out %+v err %v restarts %d", out, err, r.c.restarts)
		}
	})
	t.Run("c: the write restarted and it is still not built: no second restart", func(t *testing.T) {
		r := newWatchRig(t, SignInFact{Running: true, StartedAt: "s1", Healthy: true, Provider: ProviderNotBuilt})
		r.c.restartOnSet = true
		out, err := r.run(t)
		if err != nil || r.c.restarts != 1 || out != (signInOutput{Secret: "written", Restarted: true, Live: false, StartedAt: "restart-1"}) {
			t.Errorf("out %+v err %v restarts %d", out, err, r.c.restarts)
		}
	})
	t.Run("d: still not built after the one restart", func(t *testing.T) {
		r := newWatchRig(t, liveHealthy)
		r.c.stored = fixtureSecret
		out, err := r.run(t)
		if err != nil || r.c.restarts != 1 || out.Live || !out.Restarted {
			t.Errorf("out %+v err %v restarts %d, want success, one restart, live false", out, err, r.c.restarts)
		}
		recs := r.events("mesh.signin_still_paused")
		if len(recs) != 1 || recs[0]["level"] != "ERROR" || recs[0]["job_id"] != "job-1035" {
			t.Errorf("still-paused records %v, want one ERROR with the job id", recs)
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
		as[0].Severity != "warn" || !as[0].Since.Equal(r.now) {
		t.Fatalf("alerts %+v, want the paused warning since %v", as, r.now)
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
// collaborator.
func TestNewSignInWatch_TC1035_16_RefusesNil(t *testing.T) {
	ok := SignInWatchDeps{Coordinator: &fakeCoord{}, Secrets: &fakeSecrets{}, Now: time.Now, Log: discardLog()}
	for name, edit := range map[string]func(*SignInWatchDeps){
		"Coordinator": func(d *SignInWatchDeps) { d.Coordinator = nil },
		"Secrets":     func(d *SignInWatchDeps) { d.Secrets = nil },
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
