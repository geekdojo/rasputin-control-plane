package poolscope

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/actions/scaleset"

	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/runnerpool/internal/ghclient"
)

// wantRecord finds the one record with event and checks its fields.
func wantRecord(t *testing.T, rec *logkittest.Recorder, level slog.Level, event string, fields map[string]string) {
	t.Helper()
	var found []slog.Record
	for _, r := range rec.AtLevel(level) {
		if v, _ := logkittest.Attr(r, "event"); v == event {
			found = append(found, r)
		}
	}
	if len(found) != 1 {
		t.Fatalf("want one %s record at %s, got %d:\n%s", event, level, len(found), rec.Text())
	}
	for k, want := range fields {
		if got, _ := logkittest.Attr(found[0], k); got != want {
			t.Errorf("%s: %s = %q, want %q", event, k, got, want)
		}
	}
}

// noToken fails if the fake's token reached the log.
func (p *prig) noToken(t *testing.T, errs ...error) {
	t.Helper()
	text := p.rec.Text()
	for _, err := range errs {
		if err != nil {
			text += err.Error()
		}
	}
	if strings.Contains(text, tokenNeedle) {
		t.Error("the token reached the log or an error")
	}
}

// TC-1224-24: an empty ledger and a two-group scope create rp in group 7
// and rp-public in group 9, record both, and return each set's kind; a
// failed save or a create with no ID fails Connect, which deletes nothing
// (ScaleSetAPI has no delete).
func TestConnect_Create_TC1224_24(t *testing.T) {
	p := newPrig(t, twoGroups())
	c, err := p.r.Connect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got := []string{c.Sets[0].Name, c.Sets[0].Kind, c.Sets[1].Name, c.Sets[1].Kind}; !slices.Equal(got, []string{"rp", "private", "rp-public", "public"}) {
		t.Errorf("sets %+v", c.Sets)
	}
	if p.actions.count("create 7 rp") != 1 || p.actions.count("create 9 rp-public") != 1 {
		t.Errorf("calls %v, want rp in 7 and rp-public in 9", p.actions.log())
	}
	want := []OwnedEntry{{Key: "group:7", ScaleSetID: 100, Name: "rp", RunnerGroupID: 7}, {Key: "group:9", ScaleSetID: 101, Name: "rp-public", RunnerGroupID: 9}}
	if !slices.Equal(p.ledger.o.Sets, want) || p.ledger.o.AccountID != 777 || p.ledger.o.InstallationID != 4242 {
		t.Errorf("ledger %+v", p.ledger.o)
	}
	if c.Sets[0].ConfigURL != "https://github.com/acme" || c.Sets[1].ConfigURL != c.Sets[0].ConfigURL {
		t.Errorf("config URLs %s %s", c.Sets[0].ConfigURL, c.Sets[1].ConfigURL)
	}
	for _, v := range p.src.issued {
		if v.Len() != 0 {
			t.Error("Connect kept the token")
		}
	}

	t.Run("save fails", func(t *testing.T) {
		p := newPrig(t, twoGroups())
		p.ledger.saveErr = errors.New("relay down")
		c, err := p.r.Connect(t.Context())
		if err == nil || c != nil {
			t.Fatalf("Connect = %v, %v, want a failure", c, err)
		}
		wantRecord(t, p.rec, slog.LevelError, "poolscope.save_failed", map[string]string{"scale_set_id": "100", "key": "group:7"})
		if p.actions.count("create") != 1 {
			t.Errorf("calls %v, want the one create and no more", p.actions.log())
		}
	})
	t.Run("create with no ID", func(t *testing.T) {
		p := newPrig(t, twoGroups())
		p.actions.createID = 0
		if c, err := p.r.Connect(t.Context()); err == nil || c != nil {
			t.Fatalf("Connect = %v, %v, want a failure", c, err)
		}
		if p.ledger.saves != 0 {
			t.Error("a set with no ID was recorded")
		}
	})
}

// TC-1224-25: recorded sets that answer unchanged are reused, with no create
// and no lookup by name.
func TestConnect_Reuse_TC1224_25(t *testing.T) {
	p := newPrig(t, twoGroups())
	if _, err := p.r.Connect(t.Context()); err != nil {
		t.Fatal(err)
	}
	creates, byName, saves := p.actions.count("create"), p.actions.count("byname"), p.ledger.saves
	c, err := p.r.Connect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if p.actions.count("create") != creates || p.actions.count("byname") != byName || p.ledger.saves != saves {
		t.Errorf("calls %v, want reuse only", p.actions.log())
	}
	if c.Sets[0].ScaleSetID != 100 || c.Sets[1].ScaleSetID != 101 {
		t.Errorf("sets %+v", c.Sets)
	}
}

// TC-1224-26 and TC-1224-30: a foreign rp-public in group 9 fails Connect
// with ErrNameCollision before anything is created or saved, though the
// private target came first.
func TestConnect_NameCollision_TC1224_26(t *testing.T) {
	p := newPrig(t, twoGroups())
	p.actions.put(55, 9, "rp-public")
	c, err := p.r.Connect(t.Context())
	if !errors.Is(err, ErrNameCollision) || c != nil {
		t.Fatalf("Connect = %v, %v, want ErrNameCollision and no Connection", c, err)
	}
	if p.actions.count("create") != 0 || p.ledger.saves != 0 {
		t.Errorf("calls %v, saves %d, want none", p.actions.log(), p.ledger.saves)
	}
	if !slices.Contains(p.actions.log(), "byname 9 rp-public") {
		t.Errorf("calls %v, want the lookup in group 9", p.actions.log())
	}
	if s := p.actions.sets[55]; s.Name != "rp-public" || s.RunnerGroupID != 9 {
		t.Error("the foreign set changed")
	}
	wantRecord(t, p.rec, slog.LevelWarn, "poolscope.name_collision", map[string]string{"key": "group:9", "foreign_scale_set_id": "55"})
}

// TC-1224-27: a recorded set that now has another name or group fails
// Connect with ErrOwnedSetChanged and creates nothing.
func TestConnect_OwnedSetChanged_TC1224_27(t *testing.T) {
	for name, set := range map[string][2]any{"renamed": {7, "rp-renamed"}, "moved": {8, "rp"}} {
		t.Run(name, func(t *testing.T) {
			p := newPrig(t, privateOnly())
			p.ledger.o = Owned{Version: 1, AccountID: 777, Sets: []OwnedEntry{{Key: "group:7", ScaleSetID: 100, Name: "rp", RunnerGroupID: 7}}}
			p.actions.put(100, set[0].(int), set[1].(string))
			_, err := p.r.Connect(t.Context())
			if !errors.Is(err, ErrOwnedSetChanged) {
				t.Fatalf("Connect = %v", err)
			}
			if p.actions.count("create") != 0 {
				t.Error("a set was created")
			}
			wantRecord(t, p.rec, slog.LevelError, "poolscope.owned_set_changed", map[string]string{"scale_set_id": "100"})
		})
	}
}

// TC-1224-28: a recorded set that is gone (NotFoundError or nil, nil) is
// dropped, looked up by name, created again and recorded; the other is
// reused.
func TestConnect_RecordedSetGone_TC1224_28(t *testing.T) {
	for name, gone := range map[string]func(a *fakeActions){
		"not found": func(a *fakeActions) {
			delete(a.sets, 101)
			a.byIDErr[101] = fmt.Errorf("get: %w", scaleset.NotFoundError)
		},
		"nil, nil": func(a *fakeActions) { delete(a.sets, 101); a.byIDNil[101] = true },
	} {
		t.Run(name, func(t *testing.T) {
			p := newPrig(t, twoGroups())
			if _, err := p.r.Connect(t.Context()); err != nil {
				t.Fatal(err)
			}
			gone(p.actions)
			from := len(p.actions.log())
			c, err := p.r.Connect(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			want := []string{"group pool-private", "group pool-public", "byid 100", "byid 101", "byname 9 rp-public", "create 9 rp-public"}
			if got := p.actions.log()[from:]; !slices.Equal(got, want) {
				t.Errorf("calls %v, want %v", got, want)
			}
			if e, _ := p.ledger.o.entry("group:9"); e.ScaleSetID != 102 || c.Sets[1].ScaleSetID != 102 || c.Sets[0].ScaleSetID != 100 {
				t.Errorf("ledger %+v, sets %+v", p.ledger.o, c.Sets)
			}
		})
	}
}

// TC-1224-29: each target's group must be the checked, non-default one at
// the Actions service, or Connect creates nothing for any target.
func TestConnect_GroupCrossCheck_TC1224_29(t *testing.T) {
	for name, set := range map[string]func(a *fakeActions){
		"another ID": func(a *fakeActions) { a.groups["pool-public"].ID = 8 },
		"default":    func(a *fakeActions) { a.groups["pool-public"].IsDefault = true },
		"missing":    func(a *fakeActions) { delete(a.groups, "pool-public") },
		"errors":     func(a *fakeActions) { a.groupErr = errors.New("503") },
	} {
		t.Run(name, func(t *testing.T) {
			p := newPrig(t, twoGroups())
			set(p.actions)
			c, err := p.r.Connect(t.Context())
			if !errors.Is(err, ErrScopeMismatch) || c != nil {
				t.Fatalf("Connect = %v, %v, want ErrScopeMismatch", c, err)
			}
			if p.actions.count("create") != 0 || p.actions.count("byname") != 0 {
				t.Errorf("calls %v, want no lookup or create", p.actions.log())
			}
			key := "group:9"
			if name == "errors" {
				key = "group:7"
			}
			wantRecord(t, p.rec, slog.LevelWarn, "poolscope.scope_mismatch", map[string]string{"key": key})
		})
	}
	t.Run("another account's ledger", func(t *testing.T) {
		p := newPrig(t, twoGroups())
		p.ledger.o = Owned{Version: 1, AccountID: 5, Sets: []OwnedEntry{{Key: "group:7", ScaleSetID: 1, Name: "rp", RunnerGroupID: 7}}}
		if _, err := p.r.Connect(t.Context()); !errors.Is(err, ErrScopeMismatch) {
			t.Errorf("Connect = %v, want ErrScopeMismatch", err)
		}
		// F-1224-48: the record names both accounts and the remedy.
		wantRecord(t, p.rec, slog.LevelWarn, "poolscope.scope_mismatch", map[string]string{
			"recorded_account_id": "5", "account_id": "777",
			"remedy": "the ledger secret runner-pool-scale-sets records scale sets of another account; " +
				"revoke that account's runner pool and clear the ledger secret before binding a different account"})
	})
}

// TC-1224-31: a ledger entry for a group no longer in scope stays recorded,
// is reported and logged, and nothing is deleted.
func TestConnect_Orphans_TC1224_31(t *testing.T) {
	p := newPrig(t, twoGroups())
	if _, err := p.r.Connect(t.Context()); err != nil {
		t.Fatal(err)
	}
	p.src.set(func(f *fakeSource) { f.scope = privateOnly() })
	c, err := p.r.Connect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Sets) != 1 || len(c.Orphaned) != 1 || c.Orphaned[0].Key != "group:9" {
		t.Errorf("sets %+v orphaned %+v", c.Sets, c.Orphaned)
	}
	if _, ok := p.ledger.o.entry("group:9"); !ok {
		t.Error("the orphan was removed from the ledger")
	}
	if _, ok := p.actions.sets[101]; !ok {
		t.Error("the orphaned set was deleted")
	}
	wantRecord(t, p.rec, slog.LevelWarn, "poolscope.orphaned", map[string]string{"key": "group:9", "scale_set_id": "101"})
}

// TC-1224-32: Admit admits an unchanged scope and destroys the token;
// refuses a source error without latching; latches on any change in
// either group; and is race-free.
func TestAdmit_TC1224_32(t *testing.T) {
	connect := func(t *testing.T) (*prig, *Connection) {
		p := newPrig(t, twoGroups())
		c, err := p.r.Connect(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return p, c
	}
	p, c := connect(t)
	if err := c.Admit(t.Context()); err != nil {
		t.Fatalf("unchanged: %v", err)
	}
	if v := p.src.issued[len(p.src.issued)-1]; v.Len() != 0 {
		t.Error("Admit kept the token")
	}

	p.src.set(func(f *fakeSource) {
		f.err = fmt.Errorf("ghclient: the token: %w", &ghclient.RelayError{Status: 503, Code: "unavailable", CorrelationID: "CID9"})
	})
	if err := c.Admit(t.Context()); err == nil || errors.Is(err, ErrScopeChanged) {
		t.Errorf("source error: %v, want a refusal that is not the latch", err)
	}
	wantRecord(t, p.rec, slog.LevelWarn, "poolscope.admission_refused", map[string]string{"code": "unavailable", "status": "503", "correlation_id": "CID9"})
	p.src.set(func(f *fakeSource) { f.err = nil })
	if err := c.Admit(t.Context()); err != nil {
		t.Errorf("after the source recovered: %v", err)
	}

	for name, change := range map[string]func(s *proto.GitHubScope, f *fakeSource){
		"account":          func(s *proto.GitHubScope, _ *fakeSource) { s.Account.ID = 778 },
		"installation":     func(_ *proto.GitHubScope, f *fakeSource) { f.inst = 4243 },
		"kind":             func(s *proto.GitHubScope, _ *fakeSource) { s.Kind = proto.GitHubScopeRepository },
		"name":             func(s *proto.GitHubScope, _ *fakeSource) { s.ScaleSetName = "rp2" },
		"private group id": func(s *proto.GitHubScope, _ *fakeSource) { s.RunnerGroups[0].ID = 8 },
		"public group id":  func(s *proto.GitHubScope, _ *fakeSource) { s.RunnerGroups[1].ID = 10 },
		"group kind": func(s *proto.GitHubScope, _ *fakeSource) {
			s.RunnerGroups[0].Kind, s.RunnerGroups[1].Kind = "public", "private"
		},
		"private member": func(s *proto.GitHubScope, _ *fakeSource) { s.RunnerGroups[0].RepositoryIDs = []int64{21} },
		"public member":  func(s *proto.GitHubScope, _ *fakeSource) { s.RunnerGroups[1].RepositoryIDs = []int64{31, 32} },
		"private flag":   func(s *proto.GitHubScope, _ *fakeSource) { s.Repositories[0].Private = false },
		"public allowed": func(s *proto.GitHubScope, _ *fakeSource) { s.RunnerGroups[1].PublicAllowed = false },
		"pin": func(s *proto.GitHubScope, _ *fakeSource) {
			s.RunnerGroups[1].Workflows = []string{"acme/site/.github/workflows/x.yml@refs/heads/main"}
		},
		"private pin": func(s *proto.GitHubScope, _ *fakeSource) {
			s.RunnerGroups[0].Workflows = []string{"acme/a/.github/workflows/ci.yml@main"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			p, c := connect(t)
			p.src.set(func(f *fakeSource) {
				s := twoGroups()
				change(&s, f)
				f.scope = s
			})
			for i := range 3 {
				if err := c.Admit(t.Context()); !errors.Is(err, ErrScopeChanged) {
					t.Errorf("call %d: %v, want ErrScopeChanged", i, err)
				}
			}
			p.src.set(func(f *fakeSource) { f.scope, f.inst = twoGroups(), 4242 })
			if err := c.Admit(t.Context()); !errors.Is(err, ErrScopeChanged) {
				t.Errorf("after the change reverted: %v, want the latch to hold", err)
			}
			wantRecord(t, p.rec, slog.LevelWarn, "poolscope.admission_stopped", nil)
		})
	}

	t.Run("concurrent", func(t *testing.T) {
		p, c := connect(t)
		var wg sync.WaitGroup
		errs := make([]error, 100)
		for i := range 100 {
			wg.Go(func() {
				if i == 50 {
					p.src.set(func(f *fakeSource) { f.scope.ScaleSetName = "rp2" })
				}
				errs[i] = c.Admit(context.Background())
			})
		}
		wg.Wait()
		if err := c.Admit(t.Context()); !errors.Is(err, ErrScopeChanged) {
			t.Errorf("after the change: %v", err)
		}
		stopped := 0
		for _, r := range p.rec.AtLevel(slog.LevelWarn) {
			if v, _ := logkittest.Attr(r, "event"); v == "poolscope.admission_stopped" {
				stopped++
			}
		}
		if stopped != 1 {
			t.Errorf("%d admission_stopped records, want one", stopped)
		}
		p.noToken(t, errs...)
	})
	p.noToken(t)
}

// TC-1224-33: NewReconciler refuses any nil field.
func TestNewReconciler_TC1224_33(t *testing.T) {
	ok := func() Deps {
		log, _ := logkittest.New()
		return Deps{Source: &fakeSource{}, Ledger: &memLedger{}, GitHubURL: &url.URL{Scheme: "https", Host: "github.com"}, Log: log,
			Clients: func(proto.ScaleSetTarget) (ScaleSetAPI, error) { return newFakeActions(), nil }}
	}
	for name, mutate := range map[string]func(d *Deps){
		"Source":    func(d *Deps) { d.Source = nil },
		"Clients":   func(d *Deps) { d.Clients = nil },
		"Ledger":    func(d *Deps) { d.Ledger = nil },
		"GitHubURL": func(d *Deps) { d.GitHubURL = nil },
		"Log":       func(d *Deps) { d.Log = nil },
	} {
		d := ok()
		mutate(&d)
		if _, err := NewReconciler(d); err == nil {
			t.Errorf("a nil %s was accepted", name)
		}
	}
	if _, err := NewReconciler(ok()); err != nil {
		t.Error(err)
	}
	if _, err := NewRelayLedger(nil); err == nil {
		t.Error("a nil relay client was accepted")
	}
}

// TC-1224-40: a scope Targets refuses fails Connect with
// proto.ErrScopeInvalid before any ledger read, client or Actions call, and
// logs one WARN poolscope.scope_invalid.
func TestConnect_TargetsRefusal_TC1224_40(t *testing.T) {
	for name, c := range map[string]struct {
		scope  func() proto.GitHubScope
		reason string
	}{
		"two groups of one kind": {func() proto.GitHubScope {
			s := twoGroups()
			s.RunnerGroups[1].Kind = proto.GitHubGroupPrivate
			return s
		}, "group_kind_repeated"},
		"malformed login": {func() proto.GitHubScope { s := twoGroups(); s.Account.Login = "ac/me"; return s }, "login_invalid"},
	} {
		t.Run(name, func(t *testing.T) {
			p := newPrig(t, c.scope())
			conn, err := p.r.Connect(t.Context())
			if !errors.Is(err, proto.ErrScopeInvalid) || conn != nil {
				t.Fatalf("Connect = %v, %v, want proto.ErrScopeInvalid", conn, err)
			}
			if p.ledger.loads != 0 || p.ledger.saves != 0 || p.factCall != 0 || len(p.actions.log()) != 0 {
				t.Errorf("loads %d saves %d clients %d calls %v, want none", p.ledger.loads, p.ledger.saves, p.factCall, p.actions.log())
			}
			wantRecord(t, p.rec, slog.LevelWarn, "poolscope.scope_invalid", map[string]string{"reason": c.reason, "kind": "organization", "account_id": "777"})
			p.noToken(t, err)
		})
	}
}
