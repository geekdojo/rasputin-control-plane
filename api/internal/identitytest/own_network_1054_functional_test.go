package identitytest

// An administrator's own network access against the real identity service
// (geekdojo/geekdojo-brain#1054; TC-1054-43, TC-1054-44): giving yourself a
// grant you lack waits for a fresh sign-in, a job without the fresh mark
// can't give you one, and removing your own needs none but ends your
// sessions, the console's included, through the identity service's
// back-channel logout (F-1054-21).

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// sentenceFresh1054 is the guard's refusal of a raise without a fresh
// sign-in.
const sentenceFresh1054 = "Giving a privileged role needs you to sign in again first. Start it again from Accounts."

// networkSpec1054 is a set_network spec for id with grants.
func networkSpec1054(t *testing.T, id string, grants ...string) string {
	t.Helper()
	b, err := json.Marshal(accounts.NetworkSpec{AccountID: id, Grants: append([]string{}, grants...)})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// tc1054OwnNetwork is TC-1054-43 with TC-1054-44 inside it. It runs after
// TC-1194-29, whose own role change ends the actor's console sessions, so
// it signs the actor in to the console afresh first (F-1054-22); that
// session's identity sid is also the one the removal's back-channel logout
// names.
func (r *accountsRig) tc1054OwnNetwork(t *testing.T) {
	ctx := t.Context()
	id := r.actor.Sub
	before, err := r.users.Read(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	held := slices.Clone(before.Network)
	t.Cleanup(func() {
		// t.Context() has ended by now (F-1054-25).
		if err := r.users.SetNetwork(context.Background(), id, held); err != nil {
			t.Errorf("put the actor's network grants back: %v", err)
		}
	})
	if len(held) != 0 {
		if err := r.users.SetNetwork(ctx, id, nil); err != nil {
			t.Fatal(err)
		}
	}

	g, _ := r.consoleSignIn(t, r.actor.Name, r.actorPw, r.actorOTP)
	u, _ := url.Parse("https://" + ConsoleHost)
	var cookie secret.Value
	for _, ck := range g.jar.Cookies(u) {
		if ck.Name == auth.SessionCookieName {
			cookie = secret.New([]byte(ck.Value))
		}
	}
	if cookie.Len() == 0 {
		t.Fatal("the console sign-in set no session cookie")
	}
	p, ok, err := r.sessions.Resolve(ctx, cookie)
	if err != nil || !ok {
		t.Fatalf("resolve the actor's console session: %v %v", ok, err)
	}
	if got := gated(t, g.c); got != http.StatusOK {
		t.Fatalf("a gated route on the fresh console session: %d", got)
	}
	jobsOf := func() int {
		js, err := r.ledger.ListAllJobsByKind(ctx, accounts.KindSetNetwork)
		if err != nil {
			t.Fatal(err)
		}
		return len(js)
	}

	// Step 1: one's own [join] waits for a fresh sign-in and adds no job.
	n := jobsOf()
	ans, pending, err := r.ask(t, p, accounts.KindSetNetwork, networkSpec1054(t, id, authz.NetworkJoin), "")
	if err != nil || ans.Fresh == nil || ans.Job != nil || pending == nil {
		t.Fatalf("TC-1054-43 own set_network [join]: %+v, %v, want a pending fresh sign-in", ans, err)
	}
	r.runner.Wait()
	if got := jobsOf(); got != n {
		t.Errorf("TC-1054-43 set_network jobs %d before the fresh sign-in, had %d", got, n)
	}

	// Step 2: the fresh sign-in runs the job, and the actor holds join.
	j := r.freshSignIn(t, cookie, pending, accounts.KindSetNetwork, r.actor.Name, r.actorPw, r.actorOTP)
	succeeded(t, "TC-1054-43 own set_network [join] at the fresh sign-in", j)
	if pp, err := r.users.Read(ctx, id); err != nil || !slices.Equal(pp.Network, []string{authz.NetworkJoin}) {
		t.Fatalf("TC-1054-43 the actor's grants after the fresh sign-in: %v, %v, want [join]", pp.Network, err)
	}

	// TC-1054-44: submitted straight to the runner, as POST /api/jobs does,
	// with no fresh mark, the kind table admits it and the guard refuses it.
	direct, err := r.runner.SubmitFor(ctx, p.Submitter(), accounts.KindSetNetwork,
		accounts.NetworkSpec{AccountID: id, Grants: []string{authz.NetworkJoin, authz.NetworkGearRead}}, nil)
	if err != nil {
		t.Fatalf("TC-1054-44 the kind table refused one's own set_network: %v", err)
	}
	if got := r.job(t, direct.ID); got.Status != jobs.StatusFailed || got.Error != sentenceFresh1054 {
		t.Errorf("TC-1054-44 a job without the fresh mark: %s %q, want failed %q", got.Status, got.Error, sentenceFresh1054)
	}
	if pp, err := r.users.Read(ctx, id); err != nil || !slices.Equal(pp.Network, []string{authz.NetworkJoin}) {
		t.Errorf("TC-1054-44 the actor's grants: %v, %v, want exactly [join]", pp.Network, err)
	}

	// Step 3: removing one's own grants needs no fresh sign-in.
	if got := gated(t, g.c); got != http.StatusOK {
		t.Fatalf("TC-1054-43 a gated route before the removal: %d, want 200", got)
	}
	from := r.logoutCount()
	j = r.submitted(t, p, accounts.KindSetNetwork, networkSpec1054(t, id), "")
	succeeded(t, "TC-1054-43 own set_network []", j)
	if pp, err := r.users.Read(ctx, id); err != nil || len(pp.Network) != 0 {
		t.Errorf("TC-1054-43 the actor's grants after the removal: %v, %v, want none", pp.Network, err)
	}

	// Step 4 (F-1054-21): the removal's network_change steps end the
	// actor's identity sessions, and the back-channel logout ends the
	// console session. The identity service posts the logout token before
	// its logout call answers, so the counter is the fact.
	if subs := r.logoutSubs(t, from); !slices.Contains(subs, id) {
		t.Errorf("TC-1054-43 logout tokens after the removal name %v, want the actor", subs)
	}
	if got := gated(t, g.c); got != http.StatusUnauthorized {
		t.Errorf("TC-1054-43 the actor's console session after removing their own grants: %d, want 401 (ended)", got)
	}
}
