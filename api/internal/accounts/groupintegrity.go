package accounts

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// The integrity of group role mappings (geekdojo/geekdojo-brain#1195): only
// an api Job sets a group's console roles, and the api records each set
// (GroupRoles). A mapping made at the identity service outside the api, of
// any role, is a difference, and the check puts the group back to the
// record. While it can't, administrator tools are locked, and the lock
// names that cause (auth's optional lock reason). A check is due on the
// first drain pass after start and after any role-mapping event on a group;
// it runs when the pass ends. No timer decides anything (ARCH-FACTS).

// GroupRolesAlertID is the alert the check raises.
const GroupRolesAlertID = "accounts:group-roles-differ"

// The alert's titles and the lock's words (ERR-MESSAGE).
const (
	groupRolesRestoredTitle = "A group's role was changed outside Rasputin and was put back."
	groupRolesFailedTitle   = "A group's role was changed outside Rasputin and couldn't be put back. Administrator tools are locked until it is."
	groupRolesLockCode      = "group_roles_differ"
	groupRolesLockSentence  = "Administrator tools are locked because a group's role was changed outside Rasputin and couldn't be put back. They unlock when Rasputin puts it back; see Alerts."
	groupRolesLockLog       = "A control request was refused: a group's role differs from Rasputin's record."
)

// errGroupRolesDiffer is ControlGate's error while a group couldn't be put
// back. It names its own cause to auth's control lock.
var errGroupRolesDiffer error = groupRolesDiffer{}

type groupRolesDiffer struct{}

func (groupRolesDiffer) Error() string {
	return "accounts: a group's console roles differ from Rasputin's record and couldn't be put back"
}

// ControlLockReason is the 423 body's code and sentence and the INFO
// record's message (auth's lockReason).
func (groupRolesDiffer) ControlLockReason() (code, sentence, logMsg string) {
	return groupRolesLockCode, groupRolesLockSentence, groupRolesLockLog
}

// IntegrityUsers are the identity-service calls the check makes (*Users).
type IntegrityUsers interface {
	RoleGroups(ctx context.Context) ([]Group, error)
	SetGroupRoles(ctx context.Context, id string, roles []string) error
}

// GroupRoleIntegrityDeps are a GroupRoleIntegrity's collaborators.
type GroupRoleIntegrityDeps struct {
	Users  IntegrityUsers
	Record GroupRoleRecord
	// Lock is the one accounts lock, held through a check, so no group
	// role change is half applied while the check reads.
	Lock sync.Locker
	Now  func() time.Time
	Log  *slog.Logger
}

// GroupRoleIntegrity checks the groups' console roles against the record
// and puts them back. It is an events.AdminSink and an events.PassSink.
type GroupRoleIntegrity struct {
	d   GroupRoleIntegrityDeps
	log *slog.Logger

	mu sync.Mutex
	// due says a check runs at the next pass's end; failed that a group
	// couldn't be put back; readFailing that the last check's reads failed,
	// so an outage is one WARN.
	due, failed, readFailing bool
	alert                    *proto.Alert
}

var (
	_ events.AdminSink = (*GroupRoleIntegrity)(nil)
	_ events.PassSink  = (*GroupRoleIntegrity)(nil)
)

// NewGroupRoleIntegrity checks d and returns the check, due on the first
// pass. It does no I/O.
func NewGroupRoleIntegrity(d GroupRoleIntegrityDeps) (*GroupRoleIntegrity, error) {
	if d.Users == nil || d.Record == nil || d.Lock == nil || d.Now == nil || d.Log == nil {
		return nil, errors.New("accounts: NewGroupRoleIntegrity: a collaborator is nil")
	}
	return &GroupRoleIntegrity{d: d, log: d.Log.With("component", "accounts"), due: true}, nil
}

// AdminEvent makes a check due after a client or realm role mapping on a
// group; nothing else does.
func (g *GroupRoleIntegrity) AdminEvent(_ context.Context, e events.AdminEvent) {
	if e.ResourceType != "CLIENT_ROLE_MAPPING" && e.ResourceType != "REALM_ROLE_MAPPING" {
		return
	}
	if _, ok := mappedGroup(e.ResourcePath); ok {
		g.mu.Lock()
		g.due = true
		g.mu.Unlock()
	}
}

// PassStarted does nothing.
func (g *GroupRoleIntegrity) PassStarted(context.Context, uint64) {}

// PassEnded runs a check when one is due.
func (g *GroupRoleIntegrity) PassEnded(ctx context.Context, _ uint64) {
	g.mu.Lock()
	due := g.due
	g.mu.Unlock()
	if due {
		g.Check(ctx)
	}
}

// Check reads every group's console roles and the record, under the
// accounts lock, and puts each group that differs back to its recorded set
// (none for a group with no rows; rows of a group that no longer exists are
// ignored). A put-back is one WARN and the warning alert; a group not put
// back is one ERROR, the critical alert and the control lock, and a check
// due again. A check that finds no difference clears the alert. A read that
// fails leaves the state as it was, with one WARN per outage, and a check
// due again. It takes the accounts lock and runs CheckLocked.
func (g *GroupRoleIntegrity) Check(ctx context.Context) {
	g.d.Lock.Lock()
	defer g.d.Lock.Unlock()
	g.CheckLocked(ctx)
}

// CheckLocked is Check for a caller already holding the accounts lock (the
// start sweep, geekdojo/geekdojo-brain#1287). It reports whether every group
// now holds its recorded roles: false for a failed read or a group not put
// back.
func (g *GroupRoleIntegrity) CheckLocked(ctx context.Context) bool {
	g.mu.Lock()
	g.due = false
	g.mu.Unlock()
	rec, groups, err := g.read(ctx)
	if err != nil {
		g.mu.Lock()
		first := !g.readFailing
		g.readFailing, g.due = true, true
		g.mu.Unlock()
		if first {
			g.log.LogAttrs(ctx, slog.LevelWarn, "The groups' roles could not be read, so they are checked again on the next pass.",
				slog.String("event", "accounts.group_roles.unreadable"), slog.String("err_kind", ErrKind(err)))
		}
		return false
	}
	var restored, failed []string
	for _, gr := range groups {
		want := authz.RoleSet(rec[gr.ID])
		if slices.Equal(gr.Roles, want) {
			continue
		}
		switch err := g.d.Users.SetGroupRoles(ctx, gr.ID, want); {
		case errors.Is(err, authz.ErrNoGroup):
		case err != nil:
			failed = append(failed, gr.ID)
		default:
			restored = append(restored, gr.ID)
		}
	}
	g.decide(ctx, restored, failed)
	return len(failed) == 0
}

// read is the record and every group with its roles.
func (g *GroupRoleIntegrity) read(ctx context.Context) (map[string][]string, []Group, error) {
	rec, err := g.d.Record.All(ctx)
	if err != nil {
		return nil, nil, err
	}
	groups, err := g.d.Users.RoleGroups(ctx)
	if err != nil {
		return nil, nil, err
	}
	return rec, groups, nil
}

// decide sets the state from one check's put-backs and failures, logs them
// and raises or clears the alert.
func (g *GroupRoleIntegrity) decide(ctx context.Context, restored, failed []string) {
	g.mu.Lock()
	g.readFailing = false
	g.failed = len(failed) > 0
	switch {
	case g.failed:
		g.alert = g.newAlert(proto.AlertCrit, groupRolesFailedTitle)
		g.due = true
	case len(restored) > 0:
		g.alert = g.newAlert(proto.AlertWarn, groupRolesRestoredTitle)
		// The put-back is read again on the next pass, which clears the
		// alert when nothing differs.
		g.due = true
	default:
		g.alert = nil
	}
	g.mu.Unlock()
	if len(restored) > 0 {
		g.log.LogAttrs(ctx, slog.LevelWarn, "A group's roles were changed outside Rasputin and were put back.",
			slog.String("event", "accounts.group_roles.restored"), slog.String("groups", strings.Join(restored, ",")))
	}
	if len(failed) > 0 {
		g.log.LogAttrs(ctx, slog.LevelError, "A group's roles were changed outside Rasputin and couldn't be put back; administrator tools are locked.",
			slog.String("event", "accounts.group_roles.restore_failed"), slog.String("groups", strings.Join(failed, ",")))
	}
}

// newAlert builds the alert at severity; g.mu is held. An alert already
// raised keeps the time it was first raised.
func (g *GroupRoleIntegrity) newAlert(severity proto.AlertSeverity, title string) *proto.Alert {
	since := g.d.Now()
	if g.alert != nil {
		since = g.alert.Since
	}
	return &proto.Alert{ID: GroupRolesAlertID, Severity: severity, Source: proto.AlertSourceSecurity,
		Title: title, Detail: title, Since: since, RelatedKind: "accounts"}
}

// ControlGate is the control lock's gate: errGroupRolesDiffer while a group
// couldn't be put back, nil otherwise.
func (g *GroupRoleIntegrity) ControlGate(context.Context) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.failed {
		return errGroupRolesDiffer
	}
	return nil
}

// Alerts is the check's alert while it is raised.
func (g *GroupRoleIntegrity) Alerts(context.Context, time.Time) []proto.Alert {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.alert == nil {
		return nil
	}
	return []proto.Alert{*g.alert}
}
