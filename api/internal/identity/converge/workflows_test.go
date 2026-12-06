package converge

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identitystate"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

type noMigrations struct{}

func (noMigrations) RunJob(context.Context, string) ([]int, error) { return nil, nil }

// TC-981-14: with the three workflows registered, identity.converge goes
// through SubmitOperatorSpec and identity.migrate and identity.arm are
// refused with ErrSystemKind before any job row exists.
func TestWorkflows_WhoMaySubmit(t *testing.T) {
	store, err := jobs.OpenStore(t.Context(), filepath.Join(t.TempDir(), "jobs.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	policy, err := authz.NewKindPolicy(noAppReader{})
	if err != nil {
		t.Fatal(err)
	}
	r, err := jobs.NewAuthorizedRunner(store, nil, policy)
	if err != nil {
		t.Fatal(err)
	}
	admin := authz.Person(authz.Subject{Sub: "s-admin", Roles: []string{"admin"}})
	rig := newRig(t)
	a := newArmRig(t)
	for _, wf := range []jobs.Workflow{
		ConvergeWorkflow(rig.c, readyFunc(func(context.Context) error { return nil }), time.Minute), MigrateWorkflow(noMigrations{}, time.Minute), ArmWorkflow(a.a, time.Minute),
	} {
		r.Register(wf)
	}
	for _, kind := range []string{MigrateKind, ArmKind} {
		if _, err := r.SubmitOperatorSpec(t.Context(), kind, nil, admin); !errors.Is(err, jobs.ErrSystemKind) {
			t.Errorf("operator submit of %s = %v, want ErrSystemKind", kind, err)
		}
		if list, err := store.ListAllJobsByKind(t.Context(), kind); err != nil || len(list) != 0 {
			t.Errorf("%s: %d job rows (%v), want none", kind, len(list), err)
		}
	}
	j, err := r.SubmitOperatorSpec(t.Context(), ConvergeKind, nil, admin)
	if err != nil || j == nil {
		t.Fatalf("operator submit of %s = %v, %v; want accepted", ConvergeKind, j, err)
	}
	r.Wait()
	if list, err := store.ListAllJobsByKind(t.Context(), ConvergeKind); err != nil || len(list) != 1 {
		t.Errorf("%s: %d job rows (%v), want 1", ConvergeKind, len(list), err)
	}
}

// noAppReader is an authz.AppReader that knows no app.
type noAppReader struct{}

func (noAppReader) AppFacts(context.Context, string, string) (authz.AppFacts, error) {
	return authz.AppFacts{}, authz.ErrNoApp
}

// readyFunc is a readiness over a function.
type readyFunc func(context.Context) error

func (f readyFunc) Ready(ctx context.Context) error { return f(ctx) }

// TC-1010-30: identity.converge's step refuses while the service is not
// ready, with the state's sentence, no Admin call and no hash written; when
// ready it converges as before.
func TestConvergeWorkflow_RefusesWhileNotReady_TC1010_30(t *testing.T) {
	for _, refusal := range []error{
		&identitystate.NotReadyError{State: identitystate.Blank},
		&identitystate.NotReadyError{State: identitystate.RealmUnchecked},
		&identitystate.NotReadyError{State: identitystate.Starting},
		&identitystate.NotReadyError{State: identitystate.FeaturesUnchecked},
		context.Canceled,
	} {
		t.Run(refusal.Error(), func(t *testing.T) {
			rig := newRig(t)
			wf := ConvergeWorkflow(rig.c, readyFunc(func(context.Context) error { return refusal }), time.Minute)
			_, err := wf.Steps[0].Do(&jobs.StepCtx{Ctx: t.Context(), JobID: "j-1"})
			if err == nil || err.Error() != refusal.Error() {
				t.Fatalf("step error = %v, want %q", err, refusal.Error())
			}
			rig.kc.mu.Lock()
			calls := len(rig.kc.calls)
			rig.kc.mu.Unlock()
			if _, ok := rig.settings.m[HashKey]; ok || calls != 0 {
				t.Fatalf("a refused converge wrote: %d Admin call(s), hash stored %v", calls, ok)
			}
		})
	}
	rig := newRig(t)
	wf := ConvergeWorkflow(rig.c, readyFunc(func(context.Context) error { return nil }), time.Minute)
	out, err := wf.Steps[0].Do(&jobs.StepCtx{Ctx: t.Context(), JobID: "j-2"})
	if err != nil || !strings.Contains(string(out), `"repaired"`) {
		t.Fatalf("ready converge = %s, %v", out, err)
	}
	if rig.settings.m[HashKey] == "" {
		t.Fatal("a ready converge stored no hash")
	}
}
