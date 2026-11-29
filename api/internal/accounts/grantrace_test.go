package accounts

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// The grant race (geekdojo/geekdojo-brain#994): two account writes that
// read and write one account at once. The identity service is the row
// model (fakeKC.rows), under which two overlapping writes of a marker store
// it twice and every later write of the account is refused.

// raceSub is the account the race cases write.
const raceSub = "racer"

// secondSteps are the three markers a privileged grant sets.
var secondSteps = []string{flows.MarkerSecondStepHome, flows.MarkerSecondStepApp, flows.MarkerSecondStepAny}

// overlap holds the first user PUT on raceSub, after its rows are loaded,
// until another writer of the account either waits for the accounts lock
// (the writes are serialised) or loads its own rows for a PUT (the writes
// overlap, as they did before the fix). It records which came true.
type overlap struct {
	puts      atomic.Int32
	contended atomic.Bool
	second    atomic.Bool
}

func (o *overlap) observe(lock *countingLock) func(method, rel string) {
	return func(method, rel string) {
		if method != http.MethodPut || rel != "/users/"+raceSub || o.puts.Add(1) != 1 {
			return
		}
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			switch {
			case lock.waiting.Load() > 0:
				o.contended.Store(true)
				return
			case o.puts.Load() > 1:
				o.second.Store(true)
				return
			}
			time.Sleep(time.Millisecond)
		}
	}
}

// raceHarness is the change harness over the row model with raceSub
// complete (an authenticator app and codes), holding no marker and no app
// access, and designated app admin.
func raceHarness(t *testing.T) (*changeHarness, *overlap) {
	t.Helper()
	h := newChangeHarness(t)
	h.kc.add(person{sub: raceSub, name: raceSub, email: "racer@example.invalid", enabled: true, creds: completeCreds, actions: []any{}})
	h.kc.mu.Lock()
	h.kc.users[raceSub].rep["attributes"] = map[string]any{}
	h.kc.rows = true
	h.kc.mu.Unlock()
	if err := h.designations.Designate(t.Context(), Designation{Sub: raceSub, AppRole: AppAdmin, Reason: ReasonPrivileged}); err != nil {
		t.Fatal(err)
	}
	o := &overlap{}
	h.kc.mu.Lock()
	h.kc.observe = o.observe(h.lock)
	h.kc.mu.Unlock()
	return h, o
}

func (c *changeHarness) submitGrant(t *testing.T) string {
	t.Helper()
	j, err := c.runner.Submit(t.Context(), GrantKind, GrantSpec{AccountID: raceSub}, grantSubmitter)
	if err != nil {
		t.Fatal(err)
	}
	return j.ID
}

// healthy fails the test unless raceSub ended app admin with each marker
// stored once, no write was refused, and the designation is cleared.
func (c *changeHarness) healthy(t *testing.T) {
	t.Helper()
	for _, m := range secondSteps {
		if got := c.attr(raceSub, m); got != "true" {
			t.Errorf("%s holds %q, want one value true", m, got)
		}
	}
	if got := c.attr(raceSub, AttrAppRole); got != string(AppAdmin) {
		t.Errorf("app access %q, want admin", got)
	}
	c.kc.mu.Lock()
	rejected := c.kc.rejected
	c.kc.mu.Unlock()
	if rejected != 0 {
		t.Errorf("%d account writes were refused", rejected)
	}
	if _, ok := c.designation(t, raceSub); ok {
		t.Error("the designation was not cleared")
	}
}

// TestGrantRace_TwoGrants: two designated-role grants for one account, one
// per qualifying sign-in event, run at once. The second waits for the
// accounts lock while the first writes the markers, so no marker is stored
// twice, both succeed and the account ends app admin.
func TestGrantRace_TwoGrants(t *testing.T) {
	h, o := raceHarness(t)
	ids := []string{h.submitGrant(t), h.submitGrant(t)}
	h.runner.Wait()
	if !o.contended.Load() || o.second.Load() {
		t.Errorf("the second grant did not wait for the lock: contended %v, overlapping PUT %v", o.contended.Load(), o.second.Load())
	}
	for _, id := range ids {
		if r := h.result(t, id); r.job.Status != jobs.StatusSucceeded {
			t.Errorf("grant %s %q", r.job.Status, r.job.Error)
		}
	}
	h.healthy(t)
}

// TestGrantRace_GrantAndDrainWriter: the drain's marker writer handles a
// stored authenticator app while the grant runs. It takes the accounts
// lock, so neither write reads the account the other is writing: no
// marker is stored twice and the drain never writes back the app access
// it read before the grant.
func TestGrantRace_GrantAndDrainWriter(t *testing.T) {
	h, o := raceHarness(t)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		h.mw.UserEvent(t.Context(), events.UserEvent{Type: "UPDATE_TOTP", UserID: raceSub, CredentialType: "otp"})
	}()
	id := h.submitGrant(t)
	h.runner.Wait()
	wg.Wait()
	if !o.contended.Load() || o.second.Load() {
		t.Errorf("the writers did not take turns at the lock: contended %v, overlapping PUT %v", o.contended.Load(), o.second.Load())
	}
	if r := h.result(t, id); r.job.Status != jobs.StatusSucceeded {
		t.Errorf("grant %s %q", r.job.Status, r.job.Error)
	}
	h.healthy(t)
}

// TestGrantRace_DoubledAccountRepaired: an account the race already
// reached (each marker and its app access stored twice) is repaired by its
// next write, through Users and through the marker writer, instead of
// being refused for good. A multi-valued attribute keeps every value.
func TestGrantRace_DoubledAccountRepaired(t *testing.T) {
	doubled := func(h *changeHarness) {
		h.kc.mu.Lock()
		defer h.kc.mu.Unlock()
		h.kc.observe = nil // one writer: nothing to overlap
		attrs := map[string]any{AttrAppRole: []any{"user", "user"}, AttrNetwork: []any{"join", "gear-read"}}
		for _, m := range secondSteps {
			attrs[m] = []any{"true", "true"}
		}
		h.kc.users[raceSub].rep["attributes"] = attrs
	}
	check := func(t *testing.T, h *changeHarness, role string) {
		t.Helper()
		for _, m := range secondSteps {
			if got := h.attr(raceSub, m); got != "true" {
				t.Errorf("%s holds %q, want one value", m, got)
			}
		}
		if got := h.attr(raceSub, AttrAppRole); got != role {
			t.Errorf("app access %q, want %q", got, role)
		}
		if got := h.attr(raceSub, AttrNetwork); got != "join,gear-read" {
			t.Errorf("network %q, want both grants kept", got)
		}
	}
	t.Run("a refused write is the defect", func(t *testing.T) {
		h, _ := raceHarness(t)
		doubled(h)
		// The row model refuses the doubled values as the identity service
		// does: what Users would send without the collapse.
		h.kc.mu.Lock()
		rep := cloneAttrs(h.kc.users[raceSub].rep["attributes"])
		h.kc.mu.Unlock()
		_, err := h.kc.Admin(t.Context(), http.MethodPut, "/admin/realms/"+realm+"/users/"+raceSub, map[string]any{"attributes": rep}, nil)
		var ie *idclient.Error
		if !errors.As(err, &ie) || ie.Status != http.StatusBadRequest {
			t.Fatalf("the row model accepted doubled values: %v", err)
		}
	})
	t.Run("Users.write", func(t *testing.T) {
		h, _ := raceHarness(t)
		doubled(h)
		if err := h.users.SetAppRole(t.Context(), raceSub, AppAdmin); err != nil {
			t.Fatalf("SetAppRole on a doubled account: %v", err)
		}
		check(t, h, "admin")
		if err := h.users.SetEnabled(t.Context(), raceSub, false); err != nil {
			t.Errorf("a later write: %v", err)
		}
	})
	t.Run("the marker writer, with every marker already set", func(t *testing.T) {
		h, _ := raceHarness(t)
		doubled(h)
		if err := h.mw.BeforePrivilege(context.WithoutCancel(t.Context()), raceSub); err != nil {
			t.Fatalf("BeforePrivilege on a doubled account: %v", err)
		}
		check(t, h, "user")
		if err := h.users.SetAppRole(t.Context(), raceSub, AppAdmin); err != nil {
			t.Errorf("a later write: %v", err)
		}
	})
}

// releaseGate is a grant's accounts lock for TestGrantRace_SecondGrantCoalesces.
// The first holder waits, once it has the lock, until another caller waits
// for it; after its first release it waits again until that caller has
// taken and released the lock. A grant that released the lock with its
// designation still set lets the waiting grant read it and grant again.
type releaseGate struct {
	mu       sync.Mutex
	waiting  atomic.Int32
	locks    atomic.Int32
	unlocks  atomic.Int32
	queued   atomic.Bool
	overtook atomic.Bool
}

// gateWait polls cond until it holds or ten seconds pass; it bounds the
// wait for a test that went wrong, and decides nothing else.
func gateWait(cond func() bool) bool {
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if cond() {
			return true
		}
	}
	return false
}

func (l *releaseGate) Lock() {
	l.waiting.Add(1)
	l.mu.Lock()
	l.waiting.Add(-1)
	if l.locks.Add(1) == 1 {
		l.queued.Store(gateWait(func() bool { return l.waiting.Load() > 0 }))
	}
}

func (l *releaseGate) Unlock() {
	n := l.unlocks.Add(1)
	l.mu.Unlock()
	if n == 1 {
		l.overtook.Store(gateWait(func() bool { return l.unlocks.Load() > 1 }))
	}
}

// countingSessions and countingConsole count the session ends a grant
// makes.
type countingSessions struct {
	inner  Sessions
	endAll atomic.Int32
}

func (s *countingSessions) EndAll(ctx context.Context, sub string) error {
	s.endAll.Add(1)
	return s.inner.EndAll(ctx, sub)
}

func (s *countingSessions) EndOffline(ctx context.Context, sub string) (int, error) {
	return s.inner.EndOffline(ctx, sub)
}

type countingConsole struct {
	inner    ConsoleSessions
	endBySub atomic.Int32
}

func (c *countingConsole) EndBySub(ctx context.Context, sub string) (int64, error) {
	c.endBySub.Add(1)
	return c.inner.EndBySub(ctx, sub)
}

// TestGrantRace_SecondGrantCoalesces (F-994-31, bench F-1150-12): one
// sign-in submits up to three grants for one account. The second waits for
// the accounts lock while the first grants; the first releases the lock and
// is then held until the second has run its grant step. The first cleared
// the designation before it released the lock, so the second reads none
// and ends not_designated: the person's sessions end once.
func TestGrantRace_SecondGrantCoalesces(t *testing.T) {
	h, _ := raceHarness(t)
	h.kc.mu.Lock()
	h.kc.observe = nil // this case gates the lock, not the writes
	h.kc.mu.Unlock()
	log, _ := logkittest.New()
	lock := &releaseGate{}
	ses := &countingSessions{inner: h.sessions}
	con := &countingConsole{inner: h.console}
	g, err := NewGranter(GranterDeps{Designations: h.designations, Facts: h.ra, Markers: h.mw, Sessions: ses,
		Roles: h.users, Users: h.users, Access: h.access, Console: con, Admins: h.ra, Lock: lock, Log: log,
		StepTimeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	h.runner.Register(g.Workflow())
	ids := []string{h.submitGrant(t), h.submitGrant(t)}
	h.runner.Wait()
	if !lock.queued.Load() || !lock.overtook.Load() {
		t.Fatalf("the gate did not run: the second grant queued %v, took the lock in the gap %v", lock.queued.Load(), lock.overtook.Load())
	}
	outcomes := map[string]int{}
	for _, id := range ids {
		r := h.result(t, id)
		if r.job.Status != jobs.StatusSucceeded {
			t.Errorf("grant %s %q", r.job.Status, r.job.Error)
		}
		outcomes[r.outcome(t, StepGrantRole)]++
	}
	if outcomes[outcomeGranted] != 1 || outcomes[outcomeNotDesignated] != 1 {
		t.Errorf("grant step outcomes %v, want one granted and one not_designated", outcomes)
	}
	if n := ses.endAll.Load(); n != 1 {
		t.Errorf("EndAll ran %d times, want once", n)
	}
	if n := con.endBySub.Load(); n != 1 {
		t.Errorf("EndBySub ran %d times, want once", n)
	}
	h.healthy(t)
}
