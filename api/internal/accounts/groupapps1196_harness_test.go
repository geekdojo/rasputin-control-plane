package accounts

import (
	"context"
	"slices"
	"sync"
	"testing"
)

// The group-app fixtures of geekdojo/geekdojo-brain#1196 over the change
// harness: a switchable source of the apps a group can list.

// fakeGroupApps is a GroupAppSource, switchable, whose read can fail.
type fakeGroupApps struct {
	mu   sync.Mutex
	apps []GroupApp
	err  error
}

func (f *fakeGroupApps) GroupApps(context.Context) ([]GroupApp, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.apps), f.err
}

func (f *fakeGroupApps) set(apps ...GroupApp) {
	f.mu.Lock()
	f.apps = apps
	f.mu.Unlock()
}

func (f *fakeGroupApps) fail(err error) {
	f.mu.Lock()
	f.err = err
	f.mu.Unlock()
}

// recGroupApps is the record of each group's apps, logging each write as
// group-apps-set:<group> and group-apps-delete:<group>; setErr and
// deleteErr fail them.
type recGroupApps struct {
	inner             *GroupApps
	log               *callLog
	setErr, deleteErr error
}

func (r *recGroupApps) Set(ctx context.Context, gid string, clients []string) error {
	r.log.add("group-apps-set:" + gid)
	if r.setErr != nil {
		return r.setErr
	}
	return r.inner.Set(ctx, gid, clients)
}

func (r *recGroupApps) Delete(ctx context.Context, gid string) error {
	r.log.add("group-apps-delete:" + gid)
	if r.deleteErr != nil {
		return r.deleteErr
	}
	return r.inner.Delete(ctx, gid)
}

func (r *recGroupApps) All(ctx context.Context) (map[string][]string, error) { return r.inner.All(ctx) }

// acksGroupApps is Acks as main wires it for the groups
// (geekdojo/geekdojo-brain#1021 and #1196): a group's members and roles
// read through users, the groups' apps through rows.
func acksGroupApps(t *testing.T, facts FactsReader, users *Users, rows GroupAppReader) *Acks {
	t.Helper()
	a, err := NewAcks(AcksDeps{Facts: facts, Apps: NoAppSignIns{}, Groups: users, GroupRoles: users, GroupAppRows: rows})
	if err != nil {
		t.Fatal(err)
	}
	return a
}
