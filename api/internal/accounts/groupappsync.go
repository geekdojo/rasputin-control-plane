package accounts

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"

	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
)

// The sync of what each group's apps receive (geekdojo/geekdojo-brain#1196):
// one path, which set_group_apps', set_groups' and delete_group's group_apps
// step and the sign-in history drain both run, gives every account the
// rasputin_groups_* values the record implies (wantGroupsAttrs) and removes
// the rest. It is due on the first drain pass after start and after any
// admin event on a group, a membership or an account's update, so a rename,
// a delete, a membership change or an Admin API edit made outside Rasputin
// is put right at the next pass's end. No timer decides anything
// (ARCH-FACTS).
//
// Its own writes are USER UPDATE events, which make it due once more; that
// run finds nothing to write. A wanted attribute the profile doesn't
// declare is never written, and a write the identity service doesn't keep
// is tried once per want, so neither makes it run without end (F-1196-07).

// GroupAppSyncUsers are the identity-service calls the sync makes (*Users).
type GroupAppSyncUsers interface {
	Groups(ctx context.Context) ([]Group, error)
	GroupMembers(ctx context.Context, id string) ([]string, error)
	GroupsAttrs(ctx context.Context) (map[string]map[string][]string, error)
	DeclaredGroupsAttrs(ctx context.Context) (map[string]bool, error)
	SetGroupsAttrs(ctx context.Context, sub string, want map[string][]string) error
}

// GroupAppSyncDeps are a GroupAppSync's collaborators.
type GroupAppSyncDeps struct {
	Users  GroupAppSyncUsers
	Record GroupAppReader
	Apps   GroupAppSource
	// Lock is the one accounts lock, which PassEnded holds through a run.
	Lock sync.Locker
	Log  *slog.Logger
}

// GroupAppSync is the sync. It is an events.AdminSink and an
// events.PassSink.
type GroupAppSync struct {
	d   GroupAppSyncDeps
	log *slog.Logger

	mu sync.Mutex
	// due says a run is owed at the next pass's end; failing that the last
	// run failed, so an outage is one WARN; undeclared the clients the last
	// undeclared ERROR named; tried each account's want whose write wasn't
	// kept, so it is written once per want.
	due, failing bool
	undeclared   string
	tried        map[string]string
}

var (
	_ events.AdminSink = (*GroupAppSync)(nil)
	_ events.PassSink  = (*GroupAppSync)(nil)
)

// NewGroupAppSync checks d and returns the sync, due on the first pass. It
// does no I/O.
func NewGroupAppSync(d GroupAppSyncDeps) (*GroupAppSync, error) {
	if d.Users == nil || d.Record == nil || d.Apps == nil || d.Lock == nil || d.Log == nil {
		return nil, errors.New("accounts: NewGroupAppSync: a collaborator is nil")
	}
	return &GroupAppSync{d: d, log: d.Log.With("component", "accounts"), due: true, tried: map[string]string{}}, nil
}

// AdminEvent makes a run due after any change to a group (a rename or a
// delete, T328), to a membership (T326), or an update of an account (an
// Admin API edit of its attributes, T328); nothing else does.
func (s *GroupAppSync) AdminEvent(_ context.Context, e events.AdminEvent) {
	if e.ResourceType == "GROUP" || e.ResourceType == "GROUP_MEMBERSHIP" || e.ResourceType == "USER" && e.OperationType == "UPDATE" {
		s.setDue()
	}
}

// ClientCreated makes a run due: a groups-shaped app's client was created in
// the identity service, first or again after its sign-in was switched off
// and on, so the members of each group that lists it are owed its group
// names (F-1205-01). The caller marks the drain, whose pass's end runs it.
func (s *GroupAppSync) ClientCreated() { s.setDue() }

// PassStarted does nothing.
func (s *GroupAppSync) PassStarted(context.Context, uint64) {}

// PassEnded runs the sync, under the accounts lock, when a run is due. Its
// error is logged by Sync and dropped here: the run stays due, so the next
// pass tries again.
func (s *GroupAppSync) PassEnded(ctx context.Context, _ uint64) {
	s.mu.Lock()
	due := s.due
	s.mu.Unlock()
	if !due {
		return
	}
	s.d.Lock.Lock()
	defer s.d.Lock.Unlock()
	_, _ = s.Sync(ctx)
}

// isDue reports whether a run is owed.
func (s *GroupAppSync) isDue() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.due
}

func (s *GroupAppSync) setDue() {
	s.mu.Lock()
	s.due = true
	s.mu.Unlock()
}

// Sync reads the groups, the record, the apps, each recorded group's
// members, every account's rasputin_groups_* values and the declared ones,
// and writes each account whose values differ from what the record implies;
// the caller holds the accounts lock. An account gone since the read is
// skipped. It returns how many accounts it wrote. A read or a write that
// fails leaves a run due and is one WARN per outage.
func (s *GroupAppSync) Sync(ctx context.Context) (int, error) {
	s.mu.Lock()
	s.due = false
	s.mu.Unlock()
	want, have, declared, err := s.read(ctx)
	if err != nil {
		s.failed(ctx, err)
		return 0, err
	}
	undeclared := map[string]bool{}
	subs := map[string]bool{}
	for sub, attrs := range want {
		subs[sub] = true
		for attr := range attrs {
			if !declared[attr] {
				undeclared[attr] = true
			}
		}
	}
	for sub := range have {
		subs[sub] = true
	}
	written := 0
	var failed error
	var notKept []string
	notKeptClients := map[string]bool{}
	for _, sub := range slices.Sorted(maps.Keys(subs)) {
		target := targetAttrs(want[sub], have[sub], undeclared)
		if sameGroupsAttrs(target, have[sub]) {
			s.forget(sub)
			continue
		}
		key := wantKey(target)
		if s.wasTried(sub, key) {
			continue
		}
		switch err := s.d.Users.SetGroupsAttrs(ctx, sub, target); {
		case err == nil:
			written++
			s.forget(sub)
		case errors.Is(err, idclient.ErrNotFound):
		case errors.Is(err, ErrNotKept):
			s.remember(sub, key)
			notKept = append(notKept, sub)
			for attr := range target {
				notKeptClients[strings.TrimPrefix(attr, flows.GroupsAttrPrefix)] = true
			}
		default:
			failed = errors.Join(failed, err)
		}
	}
	s.prune(subs)
	s.report(ctx, undeclared, notKept, notKeptClients)
	if failed != nil {
		s.failed(ctx, failed)
		return written, failed
	}
	s.mu.Lock()
	s.failing = false
	s.mu.Unlock()
	if written > 0 {
		s.log.LogAttrs(ctx, slog.LevelInfo, "The apps that receive groups were brought up to date.",
			slog.String("event", "accounts.group_apps.synced"), slog.Int("accounts", written))
	}
	return written, nil
}

// read is what every account must hold, what each holds, and the declared
// attributes.
func (s *GroupAppSync) read(ctx context.Context) (want, have map[string]map[string][]string, declared map[string]bool, err error) {
	groups, err := s.d.Users.Groups(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	rows, err := s.d.Record.All(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	apps, err := groupAppsOf(ctx, s.d.Apps)
	if err != nil {
		return nil, nil, nil, err
	}
	members := map[string][]string{}
	for _, g := range groups {
		if len(rows[g.ID]) == 0 {
			continue
		}
		if members[g.ID], err = s.d.Users.GroupMembers(ctx, g.ID); err != nil {
			return nil, nil, nil, err
		}
	}
	if have, err = s.d.Users.GroupsAttrs(ctx); err != nil {
		return nil, nil, nil, err
	}
	if declared, err = s.d.Users.DeclaredGroupsAttrs(ctx); err != nil {
		return nil, nil, nil, err
	}
	return wantGroupsAttrs(groups, members, rows, apps), have, declared, nil
}

// targetAttrs is what an account is written to: want, except that an
// undeclared attribute keeps the value the account holds, so it is never
// written.
func targetAttrs(want, have map[string][]string, undeclared map[string]bool) map[string][]string {
	out := map[string][]string{}
	for attr, vs := range want {
		if !undeclared[attr] {
			out[attr] = vs
		}
	}
	for attr, vs := range have {
		if undeclared[attr] {
			out[attr] = vs
		}
	}
	return out
}

// wantKey is a want as one comparable string.
func wantKey(attrs map[string][]string) string {
	var b strings.Builder
	for _, attr := range slices.Sorted(maps.Keys(attrs)) {
		b.WriteString(attr + "=" + strings.Join(slices.Sorted(slices.Values(attrs[attr])), "\x1f") + "\x1e")
	}
	return b.String()
}

func (s *GroupAppSync) wasTried(sub, key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, ok := s.tried[sub]
	return ok && k == key
}

func (s *GroupAppSync) remember(sub, key string) {
	s.mu.Lock()
	s.tried[sub] = key
	s.mu.Unlock()
}

func (s *GroupAppSync) forget(sub string) {
	s.mu.Lock()
	delete(s.tried, sub)
	s.mu.Unlock()
}

// prune forgets the tries of accounts no longer in the run.
func (s *GroupAppSync) prune(subs map[string]bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for sub := range s.tried {
		if !subs[sub] {
			delete(s.tried, sub)
		}
	}
}

// report logs the undeclared attributes once per set of clients (ERROR: no
// account receives them), and the writes not kept (WARN, once per want),
// each with the client ids an operator acts on and no person or group name
// (LOG-STRUCT, LOG-SECRETS).
func (s *GroupAppSync) report(ctx context.Context, undeclared map[string]bool, notKept []string, notKeptClients map[string]bool) {
	var clients []string
	for attr := range undeclared {
		clients = append(clients, strings.TrimPrefix(attr, flows.GroupsAttrPrefix))
	}
	slices.Sort(clients)
	joined := strings.Join(clients, ",")
	s.mu.Lock()
	fresh := joined != s.undeclared
	s.undeclared = joined
	s.mu.Unlock()
	if fresh && len(clients) > 0 {
		s.log.LogAttrs(ctx, slog.LevelError, "An app's groups attribute isn't declared in the sign-in service, so no one receives its group names.",
			slog.String("event", "accounts.group_apps.undeclared"), slog.Int("attrs", len(clients)), slog.String("clients", joined))
	}
	if len(notKept) > 0 {
		s.log.LogAttrs(ctx, slog.LevelWarn, "The sign-in service didn't keep some accounts' group names for their apps; each is tried again when what it should hold changes.",
			slog.String("event", "accounts.group_apps.not_kept"), slog.Int("accounts", len(notKept)),
			slog.String("clients", strings.Join(slices.Sorted(maps.Keys(notKeptClients)), ",")))
	}
}

// failed leaves a run due and logs the first failure of an outage.
func (s *GroupAppSync) failed(ctx context.Context, err error) {
	s.mu.Lock()
	first := !s.failing
	s.failing, s.due = true, true
	s.mu.Unlock()
	if first {
		s.log.LogAttrs(ctx, slog.LevelWarn, "What the groups' apps receive couldn't be brought up to date, so it is tried again on the next pass.",
			slog.String("event", "accounts.group_apps.unsynced"), slog.String("err_kind", ErrKind(err)))
	}
}
