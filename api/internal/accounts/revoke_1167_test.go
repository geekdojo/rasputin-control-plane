package accounts

import (
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// A role change refreshes the target's open consoles instead of ending them
// (geekdojo/geekdojo-brain#1167, F-1167-47): the revoke chain's
// console_sessions step for role_change rewrites the sessions to the roles
// the account holds after the change, and ends them only when it can't.

// TC-1167-68: the consumer interface carries the rewrite, its
// implementations satisfy it, and auth.RefreshRoles takes the revoker's
// own collaborators with no adapter.
var (
	_ RevokeConsole     = (*auth.ConsoleSessions)(nil)
	_ RevokeConsole     = (*recConsole)(nil)
	_ auth.RoleSessions = RevokeConsole(nil)
	_ auth.RoleReader   = RevokeUsers(nil)
)

// openConsole stores a console session for sub carrying roles, as a
// sign-in would, and returns its cookie.
func (h *harness) openConsole(t *testing.T, sub, sid string, roles ...string) secret.Value {
	t.Helper()
	c, err := h.console.Create(t.Context(), auth.Principal{Sub: sub, Roles: roles, Session: auth.SessionRef{SID: sid}})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// resolve is the roles cookie's session carries, and whether it resolves.
func (h *harness) resolve(t *testing.T, cookie secret.Value) ([]string, bool) {
	t.Helper()
	p, ok, err := h.console.Resolve(t.Context(), cookie)
	if err != nil {
		t.Fatal(err)
	}
	return p.Roles, ok
}

// exact is how many calls are exactly c (callLog.only matches by prefix,
// and console-refresh starts with console).
func (l *callLog) exact(c string) int {
	n := 0
	for _, x := range l.all() {
		if x == c {
			n++
		}
	}
	return n
}

// consoleOut is the console_sessions step's recorded outcome, sessions and
// cause.
func consoleOut(r result) (string, string, string) {
	o := r.out(StepConsoleSessions)
	cause, _ := o["cause"].(string)
	return fmt.Sprint(o["outcome"]), fmt.Sprint(o["sessions"]), cause
}

// TC-1167-32 (revised for F-1167-47): set_roles raising a password-only
// account with nothing pending to admin, and grant_waiting granting its
// entry, apply with no marker call and no identity session ended, refresh
// the open console (console-refresh, never console), and the open session
// resolves admin after the job. grant_access, which runs no console step,
// leaves the open session resolving.
func TestChanges_TC1167_32_GrantsRefreshOpenConsole(t *testing.T) {
	t.Run("set_roles admin", func(t *testing.T) {
		c := newChangeHarness(t)
		c.kc.add(person{sub: "p", name: "p", email: "p@example.invalid", enabled: true, creds: []string{"password", "recovery-authn-codes"},
			actions: []any{}, appRole: "user", offline: map[string][]string{appUUID: {"off"}}})
		cookie := c.openConsole(t, "p", "sid-p")
		r := c.run(t, adminSubmitter, KindSetRoles, RoleSpec{AccountID: "p", Roles: []string{"admin"}}, true, "")
		if r.job.Status != jobs.StatusSucceeded || r.out(StepChange)["outcome"] != outcomeApplied {
			t.Fatalf("job %s %q, change %v", r.job.Status, r.job.Error, r.out(StepChange))
		}
		if n := c.log.exact("console-refresh"); n != 1 || c.log.exact("console") != 0 {
			t.Errorf("console calls %v", c.log.only("console"))
		}
		if got := c.log.only("before-require", "logout", "offline-delete"); len(got) != 0 {
			t.Errorf("a marker written or a session ended: %v", got)
		}
		if roles, ok := c.resolve(t, cookie); !ok || !slices.Equal(roles, []string{"admin"}) {
			t.Errorf("the open session resolves %v, %v", roles, ok)
		}
	})
	t.Run("grant_waiting", func(t *testing.T) {
		c := newChangeHarness(t)
		c.addWaiting(t, "w1")
		c.doneWithoutSecondStep("w1")
		cookie := c.openConsole(t, "w1", "sid-w1")
		r := c.grantWaiting(t, "w1", true)
		if r.job.Status != jobs.StatusSucceeded || r.outcome(t, StepChange) != outcomeApplied {
			t.Fatalf("job %s %q", r.job.Status, r.job.Error)
		}
		if c.log.exact("console-refresh") != 1 || c.log.exact("console") != 0 {
			t.Errorf("console calls %v", c.log.only("console"))
		}
		if got := c.log.only("before-require", "logout", "offline-delete"); len(got) != 0 {
			t.Errorf("a marker written or a session ended: %v", got)
		}
		if roles, ok := c.resolve(t, cookie); !ok || !slices.Equal(roles, []string{"admin"}) {
			t.Errorf("the open session resolves %v, %v", roles, ok)
		}
	})
	t.Run("grant_access admin", func(t *testing.T) {
		c := newChangeHarness(t)
		c.kc.add(person{sub: "p", name: "p", email: "p@example.invalid", enabled: true, console: []string{"admin"}, directAdmin: true,
			creds: []string{"password", "recovery-authn-codes"}, actions: []any{}, appRole: "user"})
		cookie := c.openConsole(t, "p", "sid-p", "admin")
		r := c.run(t, adminSubmitter, KindGrantAccess, AccessSpec{AccountID: "p", Level: "admin"}, true, "")
		if r.job.Status != jobs.StatusSucceeded || c.attr("p", AttrAppRole) != "admin" {
			t.Fatalf("job %s %q, app %q", r.job.Status, r.job.Error, c.attr("p", AttrAppRole))
		}
		if got := c.log.only("before-require", "logout", "offline-delete", "console"); len(got) != 0 {
			t.Errorf("a marker written or a session ended: %v", got)
		}
		if roles, ok := c.resolve(t, cookie); !ok || !slices.Equal(roles, []string{"admin"}) {
			t.Errorf("the open session resolves %v, %v", roles, ok)
		}
	})
}

// roleTarget seeds T, a complete account holding console, and O, another
// account, each with an open console session; it returns their cookies.
func roleTarget(t *testing.T, c *changeHarness, console ...string) (tc, oc secret.Value) {
	t.Helper()
	c.kc.add(person{sub: "t", name: "t", email: "t@example.invalid", enabled: true, console: console,
		directAdmin: slices.Contains(console, "admin"), creds: completeCreds, actions: []any{}})
	c.kc.add(person{sub: "o", name: "o", email: "o@example.invalid", enabled: true, console: []string{"operator"}, creds: completeCreds, actions: []any{}})
	return c.openConsole(t, "t", "sid-t", console...), c.openConsole(t, "o", "sid-o", "operator")
}

// noSessionEnded fails when the job ended a console or identity session.
func noSessionEnded(t *testing.T, c *changeHarness) {
	t.Helper()
	if c.log.exact("console") != 0 || len(c.log.only("logout", "offline-delete")) != 0 {
		t.Errorf("a session was ended: %v", c.log.all())
	}
}

// otherUntouched fails when O's session no longer resolves operator.
func otherUntouched(t *testing.T, c *changeHarness, oc secret.Value) {
	t.Helper()
	if roles, ok := c.resolve(t, oc); !ok || !slices.Equal(roles, []string{"operator"}) {
		t.Errorf("another account's session resolves %v, %v", roles, ok)
	}
}

// TC-1167-61: raising T from no role to viewer through the real set_roles
// workflow refreshes T's open console to viewer (the bench's F-1167-47);
// a later raise to admin at a fresh sign-in gives it admin, and moved_rows
// is not needed.
func TestSetRoles_TC1167_61_RaiseRefreshes(t *testing.T) {
	c := newChangeHarness(t)
	tc, oc := roleTarget(t, c)
	r := c.run(t, adminSubmitter, KindSetRoles, RoleSpec{AccountID: "t", Roles: []string{"viewer"}}, true, "")
	if r.job.Status != jobs.StatusSucceeded || r.out(StepChange)["outcome"] != outcomeApplied {
		t.Fatalf("job %s %q, change %v", r.job.Status, r.job.Error, r.out(StepChange))
	}
	if o, n, _ := consoleOut(r); o != outcomeRefreshed || n != "1" {
		t.Errorf("console_sessions %s sessions=%s", o, n)
	}
	if len(c.rec.Matching(slog.LevelInfo, "console_sessions: refreshed sessions=1")) != 1 {
		t.Errorf("job log %s", c.rec.Text())
	}
	if roles, ok := c.resolve(t, tc); !ok || !slices.Equal(roles, []string{"viewer"}) {
		t.Errorf("T's session resolves %v, %v", roles, ok)
	}
	noSessionEnded(t, c)
	otherUntouched(t, c, oc)

	r = c.run(t, adminSubmitter, KindSetRoles, RoleSpec{AccountID: "t", Roles: []string{"admin"}}, true, "")
	if r.job.Status != jobs.StatusSucceeded {
		t.Fatalf("admin: job %s %q", r.job.Status, r.job.Error)
	}
	if roles, ok := c.resolve(t, tc); !ok || !slices.Contains(roles, "admin") {
		t.Errorf("T's session resolves %v, %v after the raise to admin", roles, ok)
	}
	if got := r.outcome(t, StepMovedRows); got != outcomeNotNeeded {
		t.Errorf("moved_rows %q", got)
	}
	noSessionEnded(t, c)
}

// TC-1167-62: lowering T from viewer to no role keeps T's open console
// signed in with roles [] (F-1005-24 step 3); moved_rows removes.
func TestSetRoles_TC1167_62_LowerToNone(t *testing.T) {
	c := newChangeHarness(t)
	tc, oc := roleTarget(t, c, "viewer")
	r := c.run(t, adminSubmitter, KindSetRoles, RoleSpec{AccountID: "t", Roles: []string{}}, true, "")
	if r.job.Status != jobs.StatusSucceeded {
		t.Fatalf("job %s %q", r.job.Status, r.job.Error)
	}
	if o, n, _ := consoleOut(r); o != outcomeRefreshed || n != "1" {
		t.Errorf("console_sessions %s sessions=%s", o, n)
	}
	if roles, ok := c.resolve(t, tc); !ok || len(roles) != 0 {
		t.Errorf("T's session resolves %v, %v", roles, ok)
	}
	if got := r.outcome(t, StepMovedRows); got != outcomeRemoved {
		t.Errorf("moved_rows %q", got)
	}
	noSessionEnded(t, c)
	otherUntouched(t, c, oc)
}

// TC-1167-63: lowering T, one of two administrators, to operator passes
// the guard and rewrites T's open console to operator, without admin.
func TestSetRoles_TC1167_63_LowerFromAdmin(t *testing.T) {
	c := newChangeHarness(t)
	tc, oc := roleTarget(t, c, "admin")
	// Two enabled administrators, A and T: the world's other one is disabled.
	c.kc.mu.Lock()
	c.kc.users[adminB].rep["enabled"] = false
	c.kc.mu.Unlock()
	r := c.run(t, adminSubmitter, KindSetRoles, RoleSpec{AccountID: "t", Roles: []string{"operator"}}, true, "")
	if r.job.Status != jobs.StatusSucceeded {
		t.Fatalf("job %s %q", r.job.Status, r.job.Error)
	}
	if roles, ok := c.resolve(t, tc); !ok || !slices.Equal(roles, []string{"operator"}) {
		t.Errorf("T's session resolves %v, %v", roles, ok)
	}
	if o, _, _ := consoleOut(r); o != outcomeRefreshed {
		t.Errorf("console_sessions %s", o)
	}
	noSessionEnded(t, c)
	otherUntouched(t, c, oc)
}

// failOnce fails the first call matching method and a path containing part.
func failOnce(method, part string, err error) func(string, string) error {
	var done atomic.Bool
	return func(m, p string) error {
		if m == method && strings.Contains(p, part) && done.CompareAndSwap(false, true) {
			return err
		}
		return nil
	}
}

const rolesRead = "/role-mappings/clients/" + consoleUUID + "/composite"

// refreshWarns are the revoker's handled refresh failures.
func refreshWarns(h *harness) []slog.Record {
	var out []slog.Record
	for _, r := range h.rec.AtLevel(slog.LevelWarn) {
		if e, _ := logkittest.Attr(r, "event"); e == "accounts.revoke.refresh_failed" {
			out = append(out, r)
		}
	}
	return out
}

// TC-1167-64, TC-1167-65, TC-1167-66: when the roles can't be read, the
// account is gone, or the rewrite fails, the role change's console step
// ends T's sessions (ERR-CLOSED) and succeeds, recording why; a handled
// failure is one WARN naming no person, and a gone account none.
func TestRevoke_TC1167_64_66_RefreshFailsClosed(t *testing.T) {
	unreachable := &idclient.Error{Op: "admin", Path: "/admin/realms/rasputin/users/" + target + rolesRead, Status: 503, Kind: idclient.ErrUnreachable}
	cases := []struct {
		name, cause string
		setup       func(h *harness)
		warn        bool
		kind        string
	}{
		{"TC-1167-64 roles read fails", "roles", func(h *harness) { h.kc.fail = failOnce("GET", rolesRead, unreachable) }, true, fmt.Sprint(idclient.ErrUnreachable)},
		{"TC-1167-65 account gone", "gone", func(h *harness) {
			h.kc.fail = failOnce("GET", rolesRead, notFound("/admin/realms/rasputin/users/"+target+rolesRead))
		}, false, ""},
		{"TC-1167-66 rewrite fails", "store", func(h *harness) { h.rc.setErr = errors.New("disk I/O error") }, true, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.world()
			cookie := h.openConsole(t, target, "sid-t", "viewer")
			tc.setup(h)
			r := h.run(t, Spec{AccountID: target, Kind: RoleChange}, adminA)
			if r.job.Status != jobs.StatusSucceeded {
				t.Fatalf("job %s %q", r.job.Status, r.job.Error)
			}
			if o, n, cause := consoleOut(r); o != outcomeEnded || n != "1" || cause != tc.cause {
				t.Errorf("console_sessions %s sessions=%s cause=%s", o, n, cause)
			}
			if _, ok := h.resolve(t, cookie); ok {
				t.Error("T's session survived")
			}
			warns := refreshWarns(h)
			if !tc.warn {
				if len(warns) != 0 {
					t.Errorf("log %s", h.rec.Text())
				}
				return
			}
			if len(warns) != 1 {
				t.Fatalf("log %s, want one WARN accounts.revoke.refresh_failed", h.rec.Text())
			}
			for k, want := range map[string]string{"step": StepConsoleSessions, "cause": tc.cause, "sessions": "1"} {
				if v, _ := logkittest.Attr(warns[0], k); v != want {
					t.Errorf("%s=%q, want %q", k, v, want)
				}
			}
			if kind, found := logkittest.Attr(warns[0], "kind"); tc.kind != "" && kind != tc.kind || tc.kind == "" && found {
				t.Errorf("kind %q, %v", kind, found)
			}
			if text := h.rec.Text(); strings.Contains(text, target) || strings.Contains(text, "/admin/realms") {
				t.Errorf("a log line names the person: %s", text)
			}
		})
	}
}

// TC-1167-67: when the sessions can be neither rewritten nor ended, the
// job fails at console_sessions with the refresh sentence, the WARN names
// the step, and moved_rows and the later steps don't run.
func TestRevoke_TC1167_67_NeitherRefreshedNorEnded(t *testing.T) {
	cases := map[string]func(h *harness){
		"roles read error": func(h *harness) {
			h.kc.fail = failOnce("GET", rolesRead, &idclient.Error{Op: "admin", Status: 503, Kind: idclient.ErrUnreachable})
		},
		"account gone":   func(h *harness) { h.kc.fail = failOnce("GET", rolesRead, notFound(rolesRead)) },
		"rewrite failed": func(h *harness) { h.rc.setErr = errors.New("disk I/O error") },
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.world()
			h.openConsole(t, target, "sid-t", "viewer")
			setup(h)
			h.rc.endErr = errors.New("database is locked")
			r := h.run(t, Spec{AccountID: target, Kind: RoleChange}, adminA)
			if r.job.Status != jobs.StatusFailed || r.job.Error != "Rasputin couldn't update this person's open consoles. Try again." {
				t.Errorf("job %s %q", r.job.Status, r.job.Error)
			}
			if s := r.step(StepConsoleSessions); s == nil || s.Status != jobs.StepFailed {
				t.Errorf("console_sessions %+v", s)
			}
			found := false
			for _, rec := range h.rec.Matching(slog.LevelWarn, "console_sessions: failed") {
				if e, _ := logkittest.Attr(rec, "event"); e == "accounts.revoke.failed" {
					step, _ := logkittest.Attr(rec, "step")
					found = step == StepConsoleSessions
				}
			}
			if !found {
				t.Errorf("log %s", h.rec.Text())
			}
			for _, later := range []string{StepMovedRows, StepDevices, StepApps, StepNetwork} {
				if s := r.step(later); s != nil && s.Status == jobs.StepSucceeded {
					t.Errorf("%s ran", later)
				}
			}
			if got := h.log.only("moved", StepDevices, StepApps, StepNetwork); len(got) != 0 {
				t.Errorf("later steps ran: %v", got)
			}
		})
	}
}
