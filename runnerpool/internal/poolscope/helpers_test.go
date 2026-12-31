package poolscope

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/actions/scaleset"

	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/runnerpool/internal/ghclient"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// tokenNeedle is the fake source's token, which must reach no log or error.
const tokenNeedle = "ghs_poolscopeneedle1224"

// twoGroups is an accepted organization scope: private group 7 holding 21
// and 22, public group 9 holding 31 with one pin, name rp.
func twoGroups() proto.GitHubScope {
	return proto.GitHubScope{Kind: proto.GitHubScopeOrganization, ScaleSetName: "rp",
		Account: proto.GitHubAccount{ID: 777, Login: "acme", Type: "Organization"},
		RunnerGroups: []proto.GitHubRunnerGroup{
			{ID: 7, Name: "pool-private", Kind: proto.GitHubGroupPrivate, Workflows: []string{}, RepositoryIDs: []int64{21, 22}},
			{ID: 9, Name: "pool-public", Kind: proto.GitHubGroupPublic, PublicAllowed: true, WorkflowsRestricted: true,
				Workflows: []string{"acme/site/.github/workflows/ci.yml@refs/heads/main"}, RepositoryIDs: []int64{31}},
		},
		Repositories: []proto.GitHubRepository{{ID: 21, FullName: "acme/a", Private: true}, {ID: 22, FullName: "acme/b", Private: true},
			{ID: 31, FullName: "acme/site", Private: false}}}
}

// privateOnly is twoGroups without the public group.
func privateOnly() proto.GitHubScope {
	s := twoGroups()
	s.RunnerGroups, s.Repositories = s.RunnerGroups[:1], s.Repositories[:2]
	return s
}

// fakeSource answers each Token with scope (or err), counting calls, and
// keeps every token it gave so a test can check it was destroyed.
type fakeSource struct {
	mu     sync.Mutex
	scope  proto.GitHubScope
	inst   int64
	err    error
	calls  int
	issued []secret.Value
}

func (f *fakeSource) Token(context.Context) (ghclient.InstallationToken, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return ghclient.InstallationToken{}, f.err
	}
	v := secret.New([]byte(tokenNeedle))
	f.issued = append(f.issued, v)
	return ghclient.InstallationToken{Token: v, ExpiresAt: time.Now().Add(time.Hour), InstallationID: f.inst, Generation: 1, Scope: f.scope}, nil
}

func (f *fakeSource) set(fn func(f *fakeSource)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

// memLedger is an in-memory Ledger counting loads and saves.
type memLedger struct {
	mu      sync.Mutex
	o       Owned
	loads   int
	saves   int
	saveErr error
}

func (l *memLedger) Load(context.Context) (Owned, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.loads++
	o := l.o
	o.Sets = append([]OwnedEntry(nil), l.o.Sets...)
	if o.Version == 0 {
		o.Version = ledgerVersion
	}
	return o, nil
}

func (l *memLedger) Save(_ context.Context, o Owned) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.saves++
	if l.saveErr != nil {
		return l.saveErr
	}
	o.Sets = append([]OwnedEntry(nil), o.Sets...)
	l.o = o
	return nil
}

// fakeActions is the Actions service's groups and sets, shared by every
// target's client, with each call logged.
type fakeActions struct {
	mu        sync.Mutex
	groups    map[string]*scaleset.RunnerGroup
	groupErr  error
	sets      map[int]*scaleset.RunnerScaleSet
	byIDErr   map[int]error
	byIDNil   map[int]bool
	createID  int
	nextID    int
	createErr error
	calls     []string
}

func newFakeActions() *fakeActions {
	return &fakeActions{groups: map[string]*scaleset.RunnerGroup{
		"pool-private": {ID: 7, Name: "pool-private"}, "pool-public": {ID: 9, Name: "pool-public"},
	}, sets: map[int]*scaleset.RunnerScaleSet{}, byIDErr: map[int]error{}, byIDNil: map[int]bool{}, nextID: 100, createID: -1}
}

func (a *fakeActions) note(c string) { a.calls = append(a.calls, c) }

func (a *fakeActions) GetRunnerGroupByName(_ context.Context, name string) (*scaleset.RunnerGroup, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.note("group " + name)
	if a.groupErr != nil {
		return nil, a.groupErr
	}
	g, ok := a.groups[name]
	if !ok {
		return nil, errors.New("no runner group found")
	}
	c := *g
	return &c, nil
}

func (a *fakeActions) GetRunnerScaleSetByID(_ context.Context, id int) (*scaleset.RunnerScaleSet, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.note(fmt.Sprintf("byid %d", id))
	if err := a.byIDErr[id]; err != nil {
		return nil, err
	}
	s, ok := a.sets[id]
	if !ok || a.byIDNil[id] {
		return nil, nil
	}
	c := *s
	return &c, nil
}

func (a *fakeActions) GetRunnerScaleSet(_ context.Context, group int, name string) (*scaleset.RunnerScaleSet, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.note(fmt.Sprintf("byname %d %s", group, name))
	for _, s := range a.sets {
		if s.RunnerGroupID == group && s.Name == name {
			c := *s
			return &c, nil
		}
	}
	return nil, nil
}

func (a *fakeActions) CreateRunnerScaleSet(_ context.Context, s *scaleset.RunnerScaleSet) (*scaleset.RunnerScaleSet, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.note(fmt.Sprintf("create %d %s", s.RunnerGroupID, s.Name))
	if a.createErr != nil {
		return nil, a.createErr
	}
	id := a.nextID
	a.nextID++
	if a.createID >= 0 {
		id = a.createID
	}
	c := *s
	c.ID = id
	a.sets[id] = &c
	out := c
	return &out, nil
}

// put adds a set to the service.
func (a *fakeActions) put(id, group int, name string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sets[id] = &scaleset.RunnerScaleSet{ID: id, Name: name, RunnerGroupID: group}
}

func (a *fakeActions) count(prefix string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for _, c := range a.calls {
		if len(c) >= len(prefix) && c[:len(prefix)] == prefix {
			n++
		}
	}
	return n
}

func (a *fakeActions) log() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.calls...)
}

// prig is a Reconciler over the fakes.
type prig struct {
	src      *fakeSource
	ledger   *memLedger
	actions  *fakeActions
	rec      *logkittest.Recorder
	r        *Reconciler
	targets  []proto.ScaleSetTarget
	factMu   sync.Mutex
	factCall int
}

func newPrig(t *testing.T, scope proto.GitHubScope) *prig {
	t.Helper()
	log, rec := logkittest.New()
	p := &prig{src: &fakeSource{scope: scope, inst: 4242}, ledger: &memLedger{}, actions: newFakeActions(), rec: rec}
	r, err := NewReconciler(Deps{Source: p.src, Ledger: p.ledger, GitHubURL: &url.URL{Scheme: "https", Host: "github.com"}, Log: log,
		Clients: func(t proto.ScaleSetTarget) (ScaleSetAPI, error) {
			p.factMu.Lock()
			defer p.factMu.Unlock()
			p.factCall++
			p.targets = append(p.targets, t)
			return p.actions, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	p.r = r
	return p
}
