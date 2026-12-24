package accounts

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
)

// The first account's give (geekdojo/geekdojo-brain#1167) over the harness:
// the real Users and Access over the fake Admin API, and the real
// auth.FirstAdmins over the harness's SQLite.

// lockCount counts its Lock calls.
type lockCount struct {
	mu sync.Mutex
	n  atomic.Int32
}

func (l *lockCount) Lock()   { l.n.Add(1); l.mu.Lock() }
func (l *lockCount) Unlock() { l.mu.Unlock() }

// firstRig is a FirstAdmin over the harness, with the first account "fa"
// recorded: a password and recovery codes, nothing pending, no app access.
type firstRig struct {
	*harness
	admins *auth.FirstAdmins
	facts  *firstFacts
	give   *FirstAdmin
	lock   *lockCount
}

// firstFacts is the real first account's row, logging the given fact's
// write and failing it on demand.
type firstFacts struct {
	inner   *auth.FirstAdmins
	log     *callLog
	failErr error
	readErr error
}

func (f *firstFacts) FirstAdmin(ctx context.Context) (auth.FirstAdminRow, bool, error) {
	if f.readErr != nil {
		return auth.FirstAdminRow{}, false, f.readErr
	}
	return f.inner.FirstAdmin(ctx)
}

func (f *firstFacts) MarkFirstAdminGiven(ctx context.Context, sub string) error {
	f.log.add("mark-given")
	if f.failErr != nil {
		return f.failErr
	}
	return f.inner.MarkFirstAdminGiven(ctx, sub)
}

func newFirstRig(t *testing.T) *firstRig {
	t.Helper()
	h := newHarness(t)
	h.kc.add(person{sub: "fa", name: "fa", email: "fa@example.invalid", enabled: true, actions: []any{},
		creds: []string{"password", "recovery-authn-codes"}})
	admins, err := auth.NewFirstAdmins(h.auth, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if err := admins.RecordFirstAdmin(t.Context(), "fa"); err != nil {
		t.Fatal(err)
	}
	r := &firstRig{harness: h, admins: admins, facts: &firstFacts{inner: admins, log: h.log}, lock: &lockCount{}}
	if r.give, err = NewFirstAdmin(FirstAdminDeps{Roles: h.users, Users: h.users, Access: h.access, Facts: r.facts, Lock: r.lock}); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *firstRig) given(t *testing.T) bool {
	t.Helper()
	row, ok, err := r.admins.FirstAdmin(t.Context())
	if err != nil || !ok {
		t.Fatalf("first account: %v %v", ok, err)
	}
	return row.Given
}

// TC-1167-02: Give takes the lock once and gives, in order, console admin,
// the confirmed email, app access admin, then the given fact last; it reads
// no credential facts, writes no designation, calls no marker and ends no
// session; ErrNoEmail still completes it; GiveLocked under a held lock does
// not take it again; and the setting is never written. TC-1288-11 (the
// first account's part): the give reads no role table, and its
// set-rasputin_email write below is the confirmation over the built-in
// roles (geekdojo/geekdojo-brain#1288).
func TestFirstAdmin_TC1167_02_Give(t *testing.T) {
	r := newFirstRig(t)
	if err := r.give.Give(t.Context(), "fa"); err != nil {
		t.Fatal(err)
	}
	want := []string{"add-console:admin", "set-rasputin_email:fa@example.invalid", "fact", "set-attr:admin", "add-offline", "mark-given"}
	if got := r.log.only("add-console", "set-rasputin_email", "fact", "set-attr", "add-offline", "mark-given"); !slices.Equal(got, want) {
		t.Errorf("writes %v, want %v", got, want)
	}
	for _, never := range []string{"logout", "offline-delete", "console", "set-rasputin_require_mfa", "before-require"} {
		if got := r.log.only(never); len(got) != 0 {
			t.Errorf("%s ran: %v", never, got)
		}
	}
	r.kc.mu.Lock()
	gets := slices.Clone(r.kc.gets)
	r.kc.mu.Unlock()
	for _, g := range gets {
		if strings.HasSuffix(g, "/credentials") {
			t.Errorf("the give read the credentials: %s", g)
		}
	}
	if !r.given(t) || r.lock.n.Load() != 1 {
		t.Errorf("given %v, locks %d", r.given(t), r.lock.n.Load())
	}
	if ds, err := r.designations.List(t.Context()); err != nil || len(ds) != 0 {
		t.Errorf("designations %v %v", ds, err)
	}
	// A second give finds the fact set and writes nothing (F-1167-13).
	before := len(r.writes())
	if err := r.give.Give(t.Context(), "fa"); err != nil || len(r.writes()) != before {
		t.Errorf("a second give: %v, writes %v", err, r.writes())
	}
	// Another account gives nothing.
	if err := r.give.Give(t.Context(), adminA); err != nil || len(r.writes()) != before {
		t.Errorf("another account: %v, writes %v", err, r.writes())
	}

	// No email: the give still completes.
	r = newFirstRig(t)
	r.kc.mu.Lock()
	r.kc.users["fa"].rep["email"] = ""
	r.kc.mu.Unlock()
	if err := r.give.Give(t.Context(), "fa"); err != nil || !r.given(t) {
		t.Errorf("no email: %v, given %v", err, r.given(t))
	}

	// GiveLocked under the caller's lock takes no lock.
	r = newFirstRig(t)
	if err := r.give.GiveLocked(t.Context(), "fa"); err != nil || r.lock.n.Load() != 0 || !r.given(t) {
		t.Errorf("GiveLocked: %v, locks %d", err, r.lock.n.Load())
	}
	if _, err := NewFirstAdmin(FirstAdminDeps{}); err == nil {
		t.Error("NewFirstAdmin with nothing succeeded")
	}
}

// TC-1167-04: each collaborator failing in turn stops the give there,
// returns the error, writes nothing after it, and leaves the fact unset.
func TestFirstAdmin_TC1167_04_Failures(t *testing.T) {
	down := &idclient.Error{Op: "admin", Status: 503, Kind: idclient.ErrUnreachable}
	for _, c := range []struct {
		name  string
		setup func(*firstRig)
		after []string
	}{
		{"console role", func(r *firstRig) { r.kc.fail = failOn("POST", "/role-mappings/clients/", down) },
			[]string{"set-rasputin_email", "set-attr", "add-offline", "mark-given"}},
		{"email", func(r *firstRig) { r.kc.fail = failOn("PUT", "/users/fa", down) },
			[]string{"set-attr", "add-offline", "mark-given"}},
		{"app access", func(r *firstRig) { r.kc.fail = failOn("POST", "/role-mappings/realm", down) },
			[]string{"mark-given"}},
		{"given fact", func(r *firstRig) { r.facts.failErr = errors.New("disk") }, nil},
		// F-1167-13: the row read again under the lock, unreadable, gives
		// nothing.
		{"row unreadable", func(r *firstRig) { r.facts.readErr = errors.New("disk") },
			[]string{"add-console", "set-rasputin_email", "set-attr", "add-offline", "mark-given"}},
	} {
		r := newFirstRig(t)
		c.setup(r)
		if err := r.give.Give(t.Context(), "fa"); err == nil {
			t.Errorf("%s: the give succeeded", c.name)
		}
		for _, w := range c.after {
			if got := r.log.only(w); len(got) != 0 {
				t.Errorf("%s: %s ran after the failure: %v", c.name, w, got)
			}
		}
		if r.given(t) {
			t.Errorf("%s: the fact was set", c.name)
		}
	}
}

// failOn fails the Admin API calls of method whose path contains part.
func failOn(method, part string, err error) func(string, string) error {
	return func(m, p string) error {
		if m == method && strings.Contains(p, part) {
			return err
		}
		return nil
	}
}
