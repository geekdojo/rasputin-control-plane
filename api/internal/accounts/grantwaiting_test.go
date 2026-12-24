package accounts

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// Identity 5.1's moved operators over #994's change harness
// (geekdojo/geekdojo-brain#1004): C25, the waiting entry and its one-action
// grant, on the real Users, guard, designations and grant over the fake
// Admin API.

// addMoved seeds a moved operator as identity.move left it before #1167:
// enabled, app access user, the recovery-codes action, no second step,
// designated admin/admin moved. Nothing writes such a row now; a cluster
// moved before the change still holds it.
func (c *changeHarness) addMoved(t *testing.T, sub string) {
	t.Helper()
	c.addRow(t, sub, ReasonMoved)
}

// addWaiting seeds a moved operator whose designation C25 set waiting
// before #1167.
func (c *changeHarness) addWaiting(t *testing.T, sub string) {
	t.Helper()
	c.addRow(t, sub, ReasonWaiting)
}

func (c *changeHarness) addRow(t *testing.T, sub string, reason Reason) {
	t.Helper()
	c.kc.add(person{sub: sub, name: sub, enabled: true, appRole: "user", offlineRole: true,
		creds: []string{"password"}, actions: []any{"CONFIGURE_RECOVERY_AUTHN_CODES"}})
	x := Designation{Sub: sub, ConsoleRole: "admin", AppRole: AppAdmin, Reason: reason}
	if err := put(t.Context(), c.designations.db, x, time.Now()); err != nil {
		t.Fatal(err)
	}
}

// noAdmins disables the world's two administrators, so the realm has none.
func (c *changeHarness) noAdmins() {
	c.kc.mu.Lock()
	defer c.kc.mu.Unlock()
	for _, sub := range []string{adminA, adminB} {
		c.kc.users[sub].rep["enabled"] = false
	}
}

func (c *changeHarness) grantWaiting(t *testing.T, sub string, fresh bool) result {
	t.Helper()
	return c.run(t, adminSubmitter, KindGrantWaiting, AccountSpec{AccountID: sub}, fresh, "")
}

// TC-1004-05 (unit; revised for the one pre-update operator,
// geekdojo/geekdojo-brain#1167): C25 is gone. A moved designation stored
// before the change is granted once its setup completes, whether or not an
// administrator exists, with no administrator count read; a waiting row
// still grants nothing, and the Observer submits nothing for it.
func TestGrant_TC1004_05_C25(t *testing.T) {
	t.Run("a stored moved row is granted, an administrator existing", func(t *testing.T) {
		c := newChangeHarness(t)
		c.addMoved(t, "m1")
		c.complete("m1")
		r := c.grant(t, "m1")
		if r.job.Status != jobs.StatusSucceeded || r.outcome(t, StepGrantRole) != outcomeGranted {
			t.Fatalf("job %s %q, grant %q", r.job.Status, r.job.Error, r.outcome(t, StepGrantRole))
		}
		if _, found := c.designation(t, "m1"); found || !slices.Contains(c.consoleOf("m1"), "admin") || c.attr("m1", AttrAppRole) != "admin" {
			t.Errorf("designation %v, console %v, app %q", found, c.consoleOf("m1"), c.attr("m1", AttrAppRole))
		}
	})
	t.Run("a waiting account gets nothing", func(t *testing.T) {
		c := newChangeHarness(t)
		c.noAdmins()
		c.addWaiting(t, "w1")
		c.complete("w1")
		r := c.grant(t, "w1")
		if r.job.Status != jobs.StatusSucceeded || r.outcome(t, StepCheck) != outcomeWaitingForAdmin || r.step(StepGrantRole).Result != nil &&
			r.outcome(t, StepGrantRole) != outcomeNotNeeded {
			t.Errorf("job %s, check %q, grant %q", r.job.Status, r.outcome(t, StepCheck), r.outcome(t, StepGrantRole))
		}
		if len(c.consoleOf("w1")) != 0 || c.attr("w1", AttrAppRole) != "user" {
			t.Errorf("console %v, app %q; want none and user", c.consoleOf("w1"), c.attr("w1", AttrAppRole))
		}
		sub := &countSubmit{}
		log, _ := logkittest.New()
		o, err := NewObserver(ObserverDeps{Designations: c.designations, Facts: c.ra, Runner: sub, Log: log})
		if err != nil {
			t.Fatal(err)
		}
		o.SignedIn(t.Context(), "w1")
		if sub.n != 0 {
			t.Errorf("the Observer submitted %d grants for a waiting account, want 0", sub.n)
		}
	})
}

// countSubmit counts the grants an Observer submits.
type countSubmit struct {
	mu sync.Mutex
	n  int
}

func (s *countSubmit) Submit(context.Context, string, any, string) (*jobs.Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n++
	return &jobs.Job{}, nil
}

// TC-1004-14: the one-action grant of a waiting entry (F-1004-01). A
// complete waiting account ends with console admin, app admin and no
// designation. An incomplete one is confirmed, and gets both once its
// setup is complete. A row that is not waiting is refused not_waiting; a
// grant without a fresh sign-in is refused.
func TestGrantWaiting_TC1004_14(t *testing.T) {
	t.Run("complete: both roles, no designation", func(t *testing.T) {
		c := newChangeHarness(t)
		c.addWaiting(t, "w1")
		c.complete("w1")
		r := c.grantWaiting(t, "w1", true)
		if r.job.Status != jobs.StatusSucceeded || r.outcome(t, StepChange) != outcomeApplied {
			t.Fatalf("job %s %q, change %q", r.job.Status, r.job.Error, r.outcome(t, StepChange))
		}
		if !slices.Contains(c.consoleOf("w1"), "admin") || c.attr("w1", AttrAppRole) != "admin" {
			t.Errorf("console %v, app %q; want admin and admin", c.consoleOf("w1"), c.attr("w1", AttrAppRole))
		}
		if x, found := c.designation(t, "w1"); found {
			t.Errorf("designation %+v left", x)
		}
		if !slices.Contains(r.names(), StepMovedRows) {
			t.Errorf("steps %v, want #991's role_change after the change", r.names())
		}
	})
	t.Run("incomplete: confirmed, then both on completion", func(t *testing.T) {
		c := newChangeHarness(t)
		c.addWaiting(t, "w2")
		r := c.grantWaiting(t, "w2", true)
		if r.job.Status != jobs.StatusSucceeded || r.outcome(t, StepChange) != outcomeDesignated {
			t.Fatalf("job %s %q, change %q", r.job.Status, r.job.Error, r.outcome(t, StepChange))
		}
		if x, _ := c.designation(t, "w2"); x.Reason != ReasonPrivileged || x.ConsoleRole != "admin" || x.AppRole != AppAdmin {
			t.Errorf("designation %+v, want grant admin/admin", x)
		}
		if len(c.consoleOf("w2")) != 0 {
			t.Errorf("an incomplete account got console %v", c.consoleOf("w2"))
		}
		c.complete("w2")
		g := c.grant(t, "w2")
		if g.job.Status != jobs.StatusSucceeded || !slices.Contains(c.consoleOf("w2"), "admin") || c.attr("w2", AttrAppRole) != "admin" {
			t.Errorf("after completion: job %s %q, console %v, app %q", g.job.Status, g.job.Error, c.consoleOf("w2"), c.attr("w2", AttrAppRole))
		}
		if _, found := c.designation(t, "w2"); found {
			t.Error("the designation outlived the grant")
		}
	})
	t.Run("not waiting: refused", func(t *testing.T) {
		c := newChangeHarness(t)
		c.addMoved(t, "m1")
		r := c.grantWaiting(t, "m1", true)
		if r.job.Status != jobs.StatusFailed || r.job.Error != sentenceNotWaiting {
			t.Errorf("job %s %q, want failed %q", r.job.Status, r.job.Error, sentenceNotWaiting)
		}
		if rec := c.clog.Records(); !slices.ContainsFunc(rec, func(r slog.Record) bool { v, _ := logkittest.Attr(r, "code"); return v == codeNotWaiting }) {
			t.Error("no record carries code not_waiting")
		}
		if x, _ := c.designation(t, "m1"); x.Reason != ReasonMoved || len(c.consoleOf("m1")) != 0 {
			t.Errorf("a refused grant changed %+v, console %v", x, c.consoleOf("m1"))
		}
	})
	t.Run("no fresh sign-in: refused", func(t *testing.T) {
		c := newChangeHarness(t)
		c.addWaiting(t, "w3")
		c.complete("w3")
		r := c.grantWaiting(t, "w3", false)
		if r.job.Status != jobs.StatusFailed || !strings.Contains(r.job.Error, "sign in again") {
			t.Errorf("job %s %q, want refused for a fresh sign-in", r.job.Status, r.job.Error)
		}
		if x, _ := c.designation(t, "w3"); x.Reason != ReasonWaiting || len(c.consoleOf("w3")) != 0 {
			t.Errorf("a refused grant changed %+v, console %v", x, c.consoleOf("w3"))
		}
	})
}

// TC-1004-15: a lesser grant to an incomplete waiting entry gives only what
// was chosen once its setup completes, never console admin (F-1004-02).
func TestGrantWaiting_TC1004_15_LesserGrant(t *testing.T) {
	for _, tc := range []struct {
		name    string
		kind    string
		spec    any
		console []string
		app     string
		network string
	}{
		{"app administration", KindGrantAccess, AccessSpec{AccountID: "w", Level: string(AppAdmin)}, nil, "admin", ""},
		{"gear administration", KindSetNetwork, NetworkSpec{AccountID: "w", Grants: []string{authz.NetworkGearAdmin}}, nil, "user", authz.NetworkGearAdmin},
		{"console operator", KindSetRoles, RoleSpec{AccountID: "w", Roles: []string{"operator"}}, []string{"operator"}, "user", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newChangeHarness(t)
			c.addWaiting(t, "w")
			r := c.run(t, adminSubmitter, tc.kind, tc.spec, true, "")
			if r.job.Status != jobs.StatusSucceeded || r.outcome(t, StepChange) != outcomeDesignated {
				t.Fatalf("job %s %q, change %q", r.job.Status, r.job.Error, r.outcome(t, StepChange))
			}
			c.complete("w")
			g := c.grant(t, "w")
			if g.job.Status != jobs.StatusSucceeded {
				t.Fatalf("grant: %s %q", g.job.Status, g.job.Error)
			}
			if got := c.consoleOf("w"); !slices.Equal(got, tc.console) {
				t.Errorf("console %v, want %v", got, tc.console)
			}
			if got := c.attr("w", AttrAppRole); got != tc.app {
				t.Errorf("app %q, want %q", got, tc.app)
			}
			if got := c.attr("w", AttrNetwork); got != tc.network {
				t.Errorf("network %q, want %q", got, tc.network)
			}
		})
	}
}

// TC-1004-16: the waiting count counts an enabled account with no console
// role and a waiting designation, even with app user; not once it holds a
// console role; never moved, first_admin, reset or grant designations; and
// a read error is an error.
func TestWaiting_TC1004_16(t *testing.T) {
	c := newChangeHarness(t)
	ctx := t.Context()
	w, err := NewWaiting(c.users, c.designations)
	if err != nil {
		t.Fatal(err)
	}
	base, err := w.Count(ctx)
	if err != nil {
		t.Fatal(err)
	}
	c.addWaiting(t, "w1")
	c.addMoved(t, "m1")
	for _, r := range []Reason{ReasonFirstAdmin, ReasonReset, ReasonPrivileged} {
		sub := "d-" + string(r)
		c.kc.add(person{sub: sub, name: sub, enabled: true, appRole: "user"})
		if err := c.designations.Designate(ctx, Designation{Sub: sub, ConsoleRole: "admin", Reason: r}); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := w.Count(ctx); err != nil || n != base+1 {
		t.Errorf("count %d %v, want %d (the waiting entry only)", n, err, base+1)
	}
	c.kc.mu.Lock()
	c.kc.users["w1"].roles = []string{"viewer"}
	c.kc.mu.Unlock()
	if n, err := w.Count(ctx); err != nil || n != base {
		t.Errorf("with a console role: count %d %v, want %d", n, err, base)
	}
	c.kc.fail = func(string, string) error { return errors.New("down") }
	if n, err := w.Count(ctx); err == nil {
		t.Errorf("count %d with the realm unreadable, want an error", n)
	}
}
