package accounts

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
)

// The console roles' integrity (geekdojo/geekdojo-brain#1286): the
// rasputin-console client holds one client role per role in the role table,
// named by its ID, and nothing else. A client role made outside the api is
// removed; a missing one is put back, and since the identity service dropped
// every mapping of it when it went, the put-back raises a persisted alert
// that clears only when someone acknowledges or dismisses it. While the table
// is degraded the check writes nothing: it would remove every custom role. A
// check is due on the first drain pass and after any client-role admin
// event, and runs when the pass ends. No timer decides anything
// (ARCH-FACTS).

// ConsoleRoleUsers are the identity-service calls the check makes (*Users).
type ConsoleRoleUsers interface {
	ConsoleClientRoles(ctx context.Context) ([]string, error)
	CreateConsoleClientRole(ctx context.Context, name string) error
	DeleteConsoleClientRole(ctx context.Context, name string) error
}

// ConsoleRoleAlerts raises the put-back alert
// (alerts.Service.RaiseConsoleRoleRestored).
type ConsoleRoleAlerts interface {
	RaiseConsoleRoleRestored(ctx context.Context, roleID, name string, at time.Time) error
}

// ConsoleRoleTables is the current role table (*authz.Roles).
type ConsoleRoleTables interface {
	Current() *authz.RoleTable
}

// ConsoleRoleIntegrityDeps are a ConsoleRoleIntegrity's collaborators.
type ConsoleRoleIntegrityDeps struct {
	Users  ConsoleRoleUsers
	Roles  ConsoleRoleTables
	Alerts ConsoleRoleAlerts
	// Lock is the one accounts lock, held through a check.
	Lock sync.Locker
	Now  func() time.Time
	Log  *slog.Logger
}

// restored is one put-back whose alert is not raised yet.
type restored struct {
	name string
	at   time.Time
}

// ConsoleRoleIntegrity keeps the console client's roles equal to the role
// table. It is an events.AdminSink and an events.PassSink.
type ConsoleRoleIntegrity struct {
	d   ConsoleRoleIntegrityDeps
	log *slog.Logger

	mu sync.Mutex
	// due says a check runs at the next pass's end; readFailing and
	// degraded that the last check found the client roles unreadable or
	// the table degraded, so each episode is one WARN.
	due, readFailing, degraded bool
	// pending are put-backs whose alert couldn't be raised, by role ID.
	pending map[string]restored
}

var (
	_ events.AdminSink = (*ConsoleRoleIntegrity)(nil)
	_ events.PassSink  = (*ConsoleRoleIntegrity)(nil)
)

// NewConsoleRoleIntegrity checks d and returns the check, due on the first
// pass. It does no I/O.
func NewConsoleRoleIntegrity(d ConsoleRoleIntegrityDeps) (*ConsoleRoleIntegrity, error) {
	if d.Users == nil || d.Roles == nil || d.Alerts == nil || d.Lock == nil || d.Now == nil || d.Log == nil {
		return nil, errors.New("accounts: NewConsoleRoleIntegrity: a collaborator is nil")
	}
	return &ConsoleRoleIntegrity{d: d, log: d.Log.With("component", "accounts"), due: true, pending: map[string]restored{}}, nil
}

// AdminEvent makes a check due after a client role was created, changed or
// deleted; nothing else does.
func (c *ConsoleRoleIntegrity) AdminEvent(_ context.Context, e events.AdminEvent) {
	if e.ResourceType != "CLIENT_ROLE" {
		return
	}
	c.mu.Lock()
	c.due = true
	c.mu.Unlock()
}

// PassStarted does nothing.
func (c *ConsoleRoleIntegrity) PassStarted(context.Context, uint64) {}

// PassEnded runs a check when one is due.
func (c *ConsoleRoleIntegrity) PassEnded(ctx context.Context, _ uint64) {
	c.mu.Lock()
	due := c.due
	c.mu.Unlock()
	if due {
		c.Check(ctx)
	}
}

// Check takes the accounts lock and runs CheckLocked.
func (c *ConsoleRoleIntegrity) Check(ctx context.Context) {
	c.d.Lock.Lock()
	defer c.d.Lock.Unlock()
	c.CheckLocked(ctx)
}

// CheckLocked is the check for a caller already holding the accounts lock
// (the start sweep, geekdojo/geekdojo-brain#1287): it reads the console
// client's roles and the current table, removes each client role that is no
// table ID, creates each table ID that has no client role, and raises an
// alert for each one it put back. A degraded table, a read that fails, a
// repair that fails and an alert that can't be raised each leave a check
// due. It reports whether the client's roles are the table's now: false for
// a degraded table, a failed read or a failed repair.
func (c *ConsoleRoleIntegrity) CheckLocked(ctx context.Context) bool {
	c.mu.Lock()
	c.due = false
	c.mu.Unlock()
	t := c.d.Roles.Current()
	if t == nil || t.Degraded() {
		c.mu.Lock()
		first := !c.degraded
		c.degraded, c.due = true, true
		c.mu.Unlock()
		if first {
			c.log.LogAttrs(ctx, slog.LevelWarn, "The roles could not be read, so the sign-in service's console roles are left as they are until they can.",
				slog.String("event", "accounts.console_roles.table_degraded"))
		}
		return false
	}
	held, err := c.d.Users.ConsoleClientRoles(ctx)
	c.mu.Lock()
	c.degraded = false
	if err != nil {
		first := !c.readFailing
		c.readFailing, c.due = true, true
		c.mu.Unlock()
		if first {
			c.log.LogAttrs(ctx, slog.LevelWarn, "The sign-in service's console roles could not be read, so they are checked again on the next pass.",
				slog.String("event", "accounts.console_roles.unreadable"), slog.String("err_kind", ErrKind(err)), slog.String("err", err.Error()))
		}
		return false
	}
	c.readFailing = false
	c.mu.Unlock()
	failed := c.repair(ctx, t.Roles(), held)
	if c.raisePending(ctx) || failed {
		c.mu.Lock()
		c.due = true
		c.mu.Unlock()
	}
	return !failed
}

// repair removes the client roles that are no table ID and creates the
// missing ones, recording each creation as a put-back. It reports whether
// any write failed.
func (c *ConsoleRoleIntegrity) repair(ctx context.Context, want []authz.RoleView, held []string) bool {
	failed := false
	fail := func(role, op string, err error) {
		failed = true
		c.log.LogAttrs(ctx, slog.LevelError, "A console role in the sign-in service couldn't be repaired, so it is tried again on the next pass.",
			slog.String("event", "accounts.console_roles.repair_failed"), slog.String("role", role), slog.String("op", op),
			slog.String("err_kind", ErrKind(err)), slog.String("err", err.Error()))
	}
	for _, h := range held {
		if slices.ContainsFunc(want, func(v authz.RoleView) bool { return v.ID == h }) {
			continue
		}
		if err := c.d.Users.DeleteConsoleClientRole(ctx, h); err != nil {
			fail(h, "delete", err)
			continue
		}
		c.log.LogAttrs(ctx, slog.LevelWarn, "A console role made outside Rasputin was removed from the sign-in service.",
			slog.String("event", "accounts.console_roles.removed"), slog.String("role", h))
	}
	for _, v := range want {
		if slices.Contains(held, v.ID) {
			continue
		}
		if err := c.d.Users.CreateConsoleClientRole(ctx, v.ID); err != nil {
			fail(v.ID, "create", err)
			continue
		}
		c.log.LogAttrs(ctx, slog.LevelWarn, "A console role was missing from the sign-in service and was put back.",
			slog.String("event", "accounts.console_roles.restored"), slog.String("role", v.ID))
		c.mu.Lock()
		c.pending[v.ID] = restored{name: v.Name, at: c.d.Now()}
		c.mu.Unlock()
	}
	return failed
}

// raisePending raises the alert of each put-back not raised yet, keeping
// its put-back time, and reports whether any is still pending.
func (c *ConsoleRoleIntegrity) raisePending(ctx context.Context) bool {
	c.mu.Lock()
	ids := make([]string, 0, len(c.pending))
	for id := range c.pending {
		ids = append(ids, id)
	}
	c.mu.Unlock()
	slices.Sort(ids)
	left := false
	for _, id := range ids {
		c.mu.Lock()
		r := c.pending[id]
		c.mu.Unlock()
		if err := c.d.Alerts.RaiseConsoleRoleRestored(ctx, id, r.name, r.at); err != nil {
			left = true
			c.log.LogAttrs(ctx, slog.LevelError, "The alert for a console role that was put back couldn't be raised, so it is tried again on the next pass.",
				slog.String("event", "accounts.console_roles.alert_failed"), slog.String("role", id), slog.String("err_kind", ErrKind(err)), slog.String("err", err.Error()))
			continue
		}
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
	}
	return left
}
