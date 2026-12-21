package accounts

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
)

// GroupRoleSink carries a group change made at the identity service to the
// open consoles it affects (geekdojo/geekdojo-brain#1195, identity-authz.md
// §3.5.2), as auth.RoleChangeSink does for a user's own role mappings: a
// GROUP_MEMBERSHIP event refreshes the user it names, and a client or realm
// role mapping on a group refreshes every direct member of the group, each
// to the roles the account holds when the event is handled
// (auth.RefreshRoles). A group whose members can't be read stays pending and
// is tried again at the end of each drain pass. It is an events.AdminSink and
// an events.PassSink on the sign-in history drain.
type GroupRoleSink struct {
	members  GroupMembersReader
	sessions auth.RoleSessions
	roles    auth.RoleReader
	log      *slog.Logger

	mu      sync.Mutex
	pending map[string]bool
}

var (
	_ events.AdminSink = (*GroupRoleSink)(nil)
	_ events.PassSink  = (*GroupRoleSink)(nil)
)

// NewGroupRoleSink is the sink reading a group's members through members,
// and refreshing sessions to the roles read through roles. It refuses a nil
// argument.
func NewGroupRoleSink(members GroupMembersReader, sessions auth.RoleSessions, roles auth.RoleReader, log *slog.Logger) (*GroupRoleSink, error) {
	if members == nil || sessions == nil || roles == nil || log == nil {
		return nil, errors.New("accounts: NewGroupRoleSink: a collaborator is nil")
	}
	return &GroupRoleSink{members: members, sessions: sessions, roles: roles, log: log.With("component", "accounts"),
		pending: map[string]bool{}}, nil
}

// AdminEvent refreshes the accounts a group change names. Any other event
// is not this sink's.
func (k *GroupRoleSink) AdminEvent(ctx context.Context, e events.AdminEvent) {
	switch e.ResourceType {
	case "GROUP_MEMBERSHIP":
		if sub, ok := membershipUser(e.ResourcePath); ok {
			k.refresh(ctx, sub)
		}
	case "CLIENT_ROLE_MAPPING", "REALM_ROLE_MAPPING":
		if gid, ok := mappedGroup(e.ResourcePath); ok {
			k.refreshGroup(ctx, gid)
		}
	}
}

// PassStarted does nothing.
func (k *GroupRoleSink) PassStarted(context.Context, uint64) {}

// PassEnded tries each pending group again.
func (k *GroupRoleSink) PassEnded(ctx context.Context, _ uint64) {
	k.mu.Lock()
	ids := slices.Sorted(maps.Keys(k.pending))
	k.mu.Unlock()
	for _, gid := range ids {
		k.refreshGroup(ctx, gid)
	}
}

// refreshGroup refreshes every direct member of gid. A failed member read
// is one WARN naming the group, and the group stays pending.
func (k *GroupRoleSink) refreshGroup(ctx context.Context, gid string) {
	members, err := k.members.GroupMembers(ctx, gid)
	k.mu.Lock()
	if err != nil {
		k.pending[gid] = true
	} else {
		delete(k.pending, gid)
	}
	k.mu.Unlock()
	if err != nil {
		k.log.LogAttrs(ctx, slog.LevelWarn, "A group's members could not be read, so their open consoles are refreshed on the next pass.",
			slog.String("event", "accounts.group_change.members_unreadable"), slog.String("group", gid), slog.String("err_kind", ErrKind(err)))
		return
	}
	for _, sub := range members {
		k.refresh(ctx, sub)
	}
}

// refresh refreshes sub's console sessions, at auth's role-change sink's
// levels: a failure whose sessions were ended was handled (WARN); only
// sessions left neither refreshed nor ended are an ERROR.
func (k *GroupRoleSink) refresh(ctx context.Context, sub string) {
	rr, err := auth.RefreshRoles(ctx, k.sessions, k.roles, sub)
	switch {
	case err != nil:
		k.log.LogAttrs(ctx, slog.LevelError, "A group change could not refresh or end the account's console sessions.",
			slog.String("event", "accounts.group_change.refresh_failed"), slog.String("sub", sub), slog.String("cause", rr.Cause),
			slog.String("err_kind", ErrKind(err)))
	case rr.Ended && rr.Err != nil:
		k.log.LogAttrs(ctx, slog.LevelWarn, "A group change could not refresh the account's console sessions, so they were ended.",
			slog.String("event", "accounts.group_change.refresh_failed"), slog.String("sub", sub), slog.String("cause", rr.Cause),
			slog.String("err_kind", ErrKind(rr.Err)), slog.Int64("sessions", rr.Sessions))
	case rr.Sessions > 0:
		k.log.LogAttrs(ctx, slog.LevelInfo, "A group change refreshed the account's console sessions.",
			slog.String("event", "accounts.group_change.refreshed"), slog.String("sub", sub), slog.Int64("sessions", rr.Sessions),
			slog.Bool("ended", rr.Ended))
	}
}

// membershipUser is the user id of a users/<id>/groups/<gid> path.
func membershipUser(path string) (string, bool) {
	parts := strings.Split(path, "/")
	if len(parts) != 4 || parts[0] != "users" || parts[1] == "" || parts[2] != "groups" || parts[3] == "" {
		return "", false
	}
	return parts[1], true
}

// mappedGroup is the group id of a groups/<gid>/role-mappings/... path.
func mappedGroup(path string) (string, bool) {
	rest, ok := strings.CutPrefix(path, "groups/")
	if !ok {
		return "", false
	}
	gid, tail, ok := strings.Cut(rest, "/")
	if !ok || gid == "" || !strings.HasPrefix(tail, "role-mappings") {
		return "", false
	}
	return gid, true
}
