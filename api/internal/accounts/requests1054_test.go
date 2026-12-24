package accounts

import (
	"context"
	"errors"
	"log/slog"
	"reflect"
	"sync"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// netFacts1054 is each account's facts, or err for every read.
type netFacts1054 struct {
	mu    sync.Mutex
	facts map[string]authz.AccountFacts
	err   error
}

func (f *netFacts1054) Facts(_ context.Context, sub string) (authz.AccountFacts, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return authz.AccountFacts{}, f.err
	}
	return f.facts[sub], nil
}

// TC-1054-40: an administrator's own set_network that adds a grant they lack
// answers a fresh sign-in and submits nothing; their own removal and another
// person's grant are submitted with none; a facts read that fails asks for
// one and logs it (ERR-CLOSED); a batch holding their own gain answers one
// Fresh with every change, in order (geekdojo/geekdojo-brain#1054).
func TestRequests_TC1054_40_OwnNetworkFresh(t *testing.T) {
	kp, err := authz.NewKindPolicy(noApps{})
	if err != nil {
		t.Fatal(err)
	}
	facts := &netFacts1054{facts: map[string]authz.AccountFacts{
		adminA: {Sub: adminA, Roles: []string{"admin"}, Enabled: true},
		target: {Sub: target, Enabled: true},
	}}
	log, rec := logkittest.New()
	runner := &recSubmit{}
	rq, err := NewRequests(RequestsDeps{Authorizer: kp, Runner: runner, Held: NewHeld(), Facts: facts,
		Credentials: &fakeCreds{}, Clock: fixedClock(true), Acks: acksOver(t, facts), ClaimApps: &fakeApps{}, Raises: &fixedRaise{}, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	ownJoin := change(KindSetNetwork, `{"accountId":"`+adminA+`","grants":["join"]}`)
	ownNone := change(KindSetNetwork, `{"accountId":"`+adminA+`","grants":[]}`)
	otherJoin := change(KindSetNetwork, `{"accountId":"`+target+`","grants":["join"]}`)

	// 1. One's own [join]: one Fresh, nothing submitted.
	ans, err := rq.Request(t.Context(), adminSubmitter, "sid", ownJoin)
	if err != nil || ans.Fresh == nil || ans.Job != nil || len(ans.Fresh.Changes) != 1 {
		t.Fatalf("1. own set_network [join]: %+v, %v, want one Fresh", ans, err)
	}
	if c := ans.Fresh.Changes[0]; c.Kind != KindSetNetwork || !reflect.DeepEqual(c.Spec, NetworkSpec{AccountID: adminA, Grants: []string{"join"}}) {
		t.Errorf("1. the pending change %+v", c)
	}
	if len(runner.kinds) != 0 {
		t.Fatalf("1. submitted %v before the fresh sign-in", runner.kinds)
	}

	// 2. One's own removal, holding join: submitted with no Fresh.
	facts.facts[adminA] = authz.AccountFacts{Sub: adminA, Roles: []string{"admin"}, Enabled: true, Network: []string{"join"}}
	if ans, err := rq.Request(t.Context(), adminSubmitter, "sid", ownNone); err != nil || ans.Fresh != nil || ans.Job == nil || len(runner.kinds) != 1 {
		t.Errorf("2. own set_network []: %+v, %v, submitted %v, want one job and no Fresh", ans, err, runner.kinds)
	}
	facts.facts[adminA] = authz.AccountFacts{Sub: adminA, Roles: []string{"admin"}, Enabled: true}

	// 3. Another person's [join]: submitted with no Fresh, as before.
	if ans, err := rq.Request(t.Context(), adminSubmitter, "sid", otherJoin); err != nil || ans.Fresh != nil || ans.Job == nil || len(runner.kinds) != 2 {
		t.Errorf("3. another person's set_network [join]: %+v, %v, submitted %v, want one job and no Fresh", ans, err, runner.kinds)
	}

	// 5. A batch holding one's own [join] and another person's [join]:
	// one Fresh holding both, in order, and nothing submitted.
	batch := []RequestInput{ownJoin, otherJoin}
	ans, err = rq.RequestAll(t.Context(), adminSubmitter, "sid", batch, "")
	if err != nil || ans.Fresh == nil || len(ans.Jobs) != 0 || len(ans.Fresh.Changes) != 2 || len(runner.kinds) != 2 {
		t.Fatalf("5. RequestAll holding own [join]: %+v, %v, submitted %v, want one Fresh", ans, err, runner.kinds)
	}
	for i, want := range []NetworkSpec{{AccountID: adminA, Grants: []string{"join"}}, {AccountID: target, Grants: []string{"join"}}} {
		if c := ans.Fresh.Changes[i]; c.Kind != KindSetNetwork || !reflect.DeepEqual(c.Spec, want) {
			t.Errorf("5. change %d: %+v, want %+v", i, c, want)
		}
	}

	// 4. One's own [join] while the facts read fails: Fresh, one WARN
	// naming the kind and the error's kind, and no account id.
	if n := len(rec.Matching(slog.LevelWarn, "fresh sign-in")); n != 0 {
		t.Fatalf("%d facts_unreadable records before the failed read", n)
	}
	facts.err = errors.New("identity down")
	if ans, err := rq.Request(t.Context(), adminSubmitter, "sid", ownJoin); err != nil || ans.Fresh == nil || ans.Job != nil || len(runner.kinds) != 2 {
		t.Errorf("4. own set_network [join], facts unreadable: %+v, %v, submitted %v, want Fresh", ans, err, runner.kinds)
	}
	recs := rec.Matching(slog.LevelWarn, "fresh sign-in")
	if len(recs) != 1 {
		t.Fatalf("4. %d facts_unreadable records, want 1", len(recs))
	}
	r := recs[0]
	for key, want := range map[string]string{"event": "accounts.request.facts_unreadable", "kind": KindSetNetwork} {
		if got, _ := logkittest.Attr(r, key); got != want {
			t.Errorf("4. the record's %s = %q, want %q", key, got, want)
		}
	}
	if got, ok := logkittest.Attr(r, "err_kind"); !ok || got == "" {
		t.Errorf("4. the record has no err_kind")
	}
	r.Attrs(func(a slog.Attr) bool {
		if a.Value.String() == adminA {
			t.Errorf("4. the record names the account id in %s", a.Key)
		}
		return true
	})
}
