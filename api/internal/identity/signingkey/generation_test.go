package signingkey

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/converge"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// convSettings is converge's settings: the stored hash.
type convSettings struct {
	mu sync.Mutex
	m  map[string]string
}

func (s *convSettings) Get(_ context.Context, k string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[k], nil
}

func (s *convSettings) Set(_ context.Context, k, v string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[k] = v
	return nil
}

type applied struct{}

func (applied) Lagging(context.Context) (int, int, error) { return 1, 1, nil }

type readyNow struct{ err error }

func (r readyNow) Ready(context.Context) error { return r.err }

// ledger is the job ledger: one row per submitted converge.
type ledger struct{ n int }

func (l *ledger) ListJobsByKind(context.Context, string, int) ([]*jobs.Job, error) {
	if l.n == 0 {
		return nil, nil
	}
	return []*jobs.Job{{ID: fmt.Sprintf("job-%d", l.n)}}, nil
}

// trig is converge's trigger over ConvergeCond with the Keeper, the
// service continuously ready, migrations applied, and the stored hash
// equal to the desired one unless inputs changes.
type trig struct {
	tr     *converge.Trigger
	l      *ledger
	cs     *convSettings
	conv   *converge.Converger
	inputs *converge.Inputs
}

func newTrig(t *testing.T, k *Keeper) *trig {
	t.Helper()
	in := &converge.Inputs{InstallName: "Home"}
	tg := &trig{l: &ledger{}, cs: &convSettings{m: map[string]string{}}, inputs: in}
	conv, err := converge.New(converge.Deps{Admin: k.d.Admin, Settings: tg.cs, Realm: testRealm, Lock: &sync.Mutex{},
		Inputs: func(context.Context) (converge.Inputs, error) { return *in, nil }, Now: time.Now,
		Ready: func(context.Context) error { return nil }, SigningKey: k, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	tg.conv = conv
	tg.storeHash()
	tg.tr, err = converge.NewTrigger(converge.TriggerDeps{Kind: converge.ConvergeKind, Ready: readyNow{}, Ledger: tg.l,
		Cond: converge.ConvergeCond(conv, applied{}, k), CondErrLevel: slog.LevelWarn, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	return tg
}

func (tg *trig) storeHash() {
	tg.cs.m[converge.HashKey] = converge.NewDesired(*tg.inputs).Hash()
}

// due is one scheduler check; a due job is submitted, so the ledger gains
// its row.
func (tg *trig) due(t *testing.T) bool {
	t.Helper()
	d, _ := tg.tr.Due(t.Context())
	if d {
		tg.l.n++
	}
	return d
}

// rearmKey is ConvergeCond's re-arm key as it reads now.
func rearmKey(t *testing.T, k *Keeper, conv *converge.Converger) string {
	t.Helper()
	_, _, key, err := converge.ConvergeCond(conv, applied{}, k)(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func clientEvent(op string) events.AdminEvent {
	return events.AdminEvent{ID: op, OperationType: op, ResourceType: "CLIENT", ResourcePath: "clients/x"}
}

// TC-1033-22: the generation's sources, and ConvergeCond's due-once.
func TestGeneration_TC1033_22(t *testing.T) {
	r := newRig(t)
	ctx := t.Context()
	// The record has no devices: a CLIENT DELETE, a CLIENT UPDATE and every
	// COMPONENT event leave it.
	for _, e := range []events.AdminEvent{clientEvent("DELETE"), clientEvent("UPDATE"),
		{OperationType: "CREATE", ResourceType: "COMPONENT"}, {OperationType: "UPDATE", ResourceType: "COMPONENT"},
		{OperationType: "DELETE", ResourceType: "COMPONENT"}} {
		r.k.AdminEvent(ctx, e)
	}
	if g := r.k.Generation(); g != 0 {
		t.Fatalf("generation %d after events that are not sources", g)
	}
	// A device pending: a CLIENT DELETE bumps it once; an UPDATE does not.
	r.settings.m[RecordKey] = record{Kid: r.ours.Kid, CertSHA256: r.ours.CertSHA256, Reimport: []string{"dev-a"}}.encode()
	r.k.AdminEvent(ctx, clientEvent("UPDATE"))
	r.k.AdminEvent(ctx, events.AdminEvent{OperationType: "DELETE", ResourceType: "COMPONENT"})
	r.k.AdminEvent(ctx, clientEvent("DELETE"))
	if g := r.k.Generation(); g != 1 {
		t.Fatalf("generation %d after one pending device's deletion, want 1", g)
	}
	// An unreadable record bumps too: an extra check is harmless.
	r.settings.getErr = errors.New("locked")
	r.k.AdminEvent(ctx, clientEvent("DELETE"))
	r.settings.getErr = nil
	if g := r.k.Generation(); g != 2 {
		t.Fatalf("generation %d, want 2", g)
	}
	// A rotation's end bumps it, on success (and, TC-1033-21, on a failure
	// after the create).
	if _, err := r.k.RotateJob(ctx, "j", r.token(t)); err != nil {
		t.Fatal(err)
	}
	if g := r.k.Generation(); g != 3 {
		t.Fatalf("generation %d after a rotation, want 3", g)
	}

	// Case one: no hash difference, one converge already run this episode.
	r = newRig(t)
	tg := newTrig(t, r.k)
	if !tg.due(t) {
		t.Fatal("not due on the readiness episode")
	}
	if tg.due(t) {
		t.Fatal("due again in the episode")
	}
	if key := rearmKey(t, r.k, tg.conv); key != "" {
		t.Fatalf("re-arm key %q before any bump", key)
	}
	if _, err := r.k.RotateJob(t.Context(), "j", r.token(t)); err != nil {
		t.Fatal(err)
	}
	if key := rearmKey(t, r.k, tg.conv); key != "signing:1" {
		t.Errorf("re-arm key %q, want signing:1 folded in", key)
	}
	if !tg.due(t) {
		t.Error("not due after the bump")
	}
	if tg.due(t) {
		t.Error("due again on the check after")
	}

	// Case two: a hash difference while the generation is above 0.
	tg.inputs.InstallName = "Renamed"
	if key := rearmKey(t, r.k, tg.conv); key != converge.NewDesired(*tg.inputs).Hash()+"signing:1" {
		t.Errorf("re-arm key %q, want the hash with signing:1", key)
	}
	if !tg.due(t) {
		t.Error("not due for the hash difference")
	}
	tg.storeHash()
	_ = tg.due(t) // may be due once more (F-1033-10, accepted gap)
	for i := 0; i < 3; i++ {
		if tg.due(t) {
			t.Errorf("due on check %d after the hash was stored", i)
		}
	}
}

// TC-1033-33: converge's own writes never re-arm converge. With no enabled
// RS256 key the alert is raised and a fallback-RS256 reappears before each
// run; the COMPONENT DELETE converge's fallback delete makes, and the
// COMPONENT CREATE of the fallback coming back, reach the Keeper as the
// drain delivers them. Over five checks no further converge is due; a
// rotation's end still makes exactly one due.
func TestGeneration_TC1033_33_NoSelfRearm(t *testing.T) {
	r := newRig(t)
	r.kc.comps = append(otherProviders(), &fcomp{id: "k-fb", name: "fallback-RS256", providerID: "rsa-generated",
		cfg: map[string][]string{"algorithm": {"RS256"}}})
	r.check(t)
	wantAlert(t, r)
	tg := newTrig(t, r.k)
	if !tg.due(t) {
		t.Fatal("not due on the readiness episode")
	}
	key := rearmKey(t, r.k, tg.conv)
	for i := 0; i < 5; i++ {
		// The run deletes the fallback; Keycloak makes it again.
		r.k.AdminEvent(t.Context(), events.AdminEvent{OperationType: "DELETE", ResourceType: "COMPONENT", ResourcePath: "components/k-fb"})
		r.k.AdminEvent(t.Context(), events.AdminEvent{OperationType: "CREATE", ResourceType: "COMPONENT", ResourcePath: "components/k-fb2"})
		if tg.due(t) {
			t.Errorf("due on check %d", i)
		}
	}
	if r.k.Generation() != 0 || rearmKey(t, r.k, tg.conv) != key {
		t.Errorf("generation %d, key %q; want 0 and %q", r.k.Generation(), rearmKey(t, r.k, tg.conv), key)
	}
	r.kc.comps = append(r.kc.comps, signingComp("k-ours", ComponentName, ProviderID, r.ours))
	if _, err := r.k.RotateJob(t.Context(), "j", r.token(t)); err != nil {
		t.Fatal(err)
	}
	if !tg.due(t) || tg.due(t) {
		t.Error("a rotation's end did not make exactly one converge due")
	}
}

// fakeRotator records RotateJob's calls.
type fakeRotator struct {
	tokens []string
	k      *Keeper
}

func (f *fakeRotator) RotateJob(ctx context.Context, jobID, tok string) (Result, error) {
	f.tokens = append(f.tokens, tok)
	return f.k.RotateJob(ctx, jobID, tok)
}

// TC-1033-23: the workflow.
func TestWorkflow_TC1033_23(t *testing.T) {
	r := newRig(t)
	fr := &fakeRotator{k: r.k}
	wf := RotateWorkflow(fr, readyNow{}, time.Minute)
	if wf.Kind != "identity.rotate_signing_key" || wf.System || len(wf.Steps) != 1 {
		t.Fatalf("workflow %+v", wf)
	}
	run := func(wf jobs.Workflow, spec string) (json.RawMessage, error) {
		return wf.Steps[0].Do(&jobs.StepCtx{Ctx: t.Context(), JobID: "job-w", Spec: json.RawMessage(spec)})
	}
	refused := errors.New("The sign-in service isn't ready.")
	if _, err := run(RotateWorkflow(fr, readyNow{err: refused}, time.Minute), `{"stateToken":"x"}`); err != refused {
		t.Errorf("not ready: %v", err)
	}
	if len(r.kc.calls) != 0 || len(fr.tokens) != 0 {
		t.Errorf("a not-ready step made calls %v", r.kc.calls)
	}
	for _, spec := range []string{`{}`, ``, `not json`} {
		_, err := run(wf, spec)
		if err == nil || err.Error() != string(errStale) {
			t.Errorf("spec %q: %v, want the stale sentence", spec, err)
		}
	}
	tok := r.token(t)
	out, err := run(wf, `{"stateToken":"`+tok+`"}`)
	if err != nil {
		t.Fatal(err)
	}
	if fr.tokens[len(fr.tokens)-1] != tok {
		t.Errorf("RotateJob got %q, want the spec's token", fr.tokens)
	}
	var res Result
	if json.Unmarshal(out, &res) != nil || res.Kid == "" || res.Reimport == nil {
		t.Errorf("result %s", out)
	}
}
