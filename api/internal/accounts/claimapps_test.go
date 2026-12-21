package accounts

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// Identity 6.3's claims (geekdojo/geekdojo-brain#1021) over #994's harness:
// the real Users, Requests and Changes over the fake Admin API, with the
// app clients a claim can be sent to and a switchable ClaimApps fixture.

// The fixture apps: A reads tier for its own access, B reads nothing.
var (
	appA = ClaimApp{ClientID: "app-a", Name: "Ledger", Reserved: []string{"tier"}}
	appB = ClaimApp{ClientID: "app-b", Name: "Notes"}
)

// appsHarness is a change harness whose fixture lists apps A and B, each
// with its client at the fake.
func appsHarness(t *testing.T) *changeHarness {
	t.Helper()
	h := newChangeHarness(t)
	h.kc.addAppClients(appA.ClientID, appB.ClientID)
	h.apps.set(appA, appB)
	return h
}

// claimRequest is a define_claim request.
func claimRequest(name, kind string, clients ...string) RequestInput {
	spec := `{"name":"` + name + `","kind":"` + kind + `"`
	if clients != nil {
		spec += `,"clients":["` + strings.Join(clients, `","`) + `"]`
	}
	return change(KindDefineClaim, spec+`}`)
}

// refusedAs fails the test unless err is a *DefinitionRefused with code and
// sentence.
func refusedAs(t *testing.T, what string, err error, code, sentence string) {
	t.Helper()
	var dr *DefinitionRefused
	if !errors.As(err, &dr) || dr.Code != code || dr.Sentence != sentence {
		t.Errorf("%s: %v, want %s %q", what, err, code, sentence)
	}
}

// TC-1021-01: define_claim named groups, roles or rasputin_x, alone or in a
// batch, answers DefinitionRefused claim_reserved with the reserved
// sentence and submits nothing; the same names submitted as POST /api/jobs
// does fail at the Job's step with the same sentence.
func TestClaims_TC1021_01_ReservedRefusedOnRequest(t *testing.T) {
	h := appsHarness(t)
	for _, name := range []string{"groups", "roles", "rasputin_x"} {
		_, err := h.requests.Request(t.Context(), adminSubmitter, "sid", claimRequest(name, ClaimText))
		refusedAs(t, name, err, "claim_reserved", sentenceClaimReserved)
		_, err = h.requests.RequestAll(t.Context(), adminSubmitter, "sid",
			[]RequestInput{change(KindDefineGroup, `{"name":"Staff"}`), claimRequest(name, ClaimText)}, "")
		refusedAs(t, name+" in a batch", err, "claim_reserved", sentenceClaimReserved)
	}
	if n := h.jobCount(t); n != 0 {
		t.Fatalf("%d jobs submitted for refused names", n)
	}
	for _, name := range []string{"groups", "roles", "rasputin_x"} {
		r := h.operatorSpec(t, adminSubmitter, KindDefineClaim, `{"name":"`+name+`","kind":"text"}`)
		if r.job.Status != jobs.StatusFailed || r.job.Error != sentenceClaimReserved {
			t.Errorf("POST /api/jobs %s: %s %q", name, r.job.Status, r.job.Error)
		}
	}
	// A group name its rule refuses is refused on request too.
	_, err := h.requests.Request(t.Context(), adminSubmitter, "sid", change(KindDefineGroup, `{"name":"a/b"}`))
	refusedAs(t, "a group name", err, "group_name", sentenceGroupName)
}

// TC-1021-02: a name a chosen app reserves is refused with a sentence
// naming the app; the same name sent only to an app that doesn't reserve
// it is submitted; a client that is not a listed app is refused; with no
// ClaimApps every chosen client is refused. A Job submitted directly is
// refused at its step, which reads the apps under the accounts lock.
func TestClaims_TC1021_02_ChosenApps(t *testing.T) {
	h := appsHarness(t)
	reserved := fmt.Sprintf(sentenceClaimAppReserved, "Ledger", "tier")
	if reserved != "Ledger reads tier for its own access, so a claim with that name can't go to it. Choose another name." {
		t.Errorf("the reserved sentence: %q", reserved)
	}
	_, err := h.requests.Request(t.Context(), adminSubmitter, "sid", claimRequest("tier", ClaimText, "app-a"))
	refusedAs(t, "tier to A", err, "claim_app_reserved", reserved)
	_, err = h.requests.Request(t.Context(), adminSubmitter, "sid", claimRequest("tier", ClaimText, "app-z"))
	refusedAs(t, "tier to Z", err, "claim_app_unknown", sentenceClaimAppKnown)
	_, err = h.requests.Request(t.Context(), adminSubmitter, "sid", claimRequest("tier", ClaimText, "app-b", "app-a"))
	refusedAs(t, "tier to B and A", err, "claim_app_reserved", reserved)
	if n := h.jobCount(t); n != 0 {
		t.Fatalf("%d jobs submitted for refused apps", n)
	}
	ans, err := h.requests.Request(t.Context(), adminSubmitter, "sid", claimRequest("tier", ClaimText, "app-b"))
	if err != nil || ans.Job == nil {
		t.Fatalf("tier to B: %+v, %v", ans, err)
	}
	h.runner.Wait()
	if got := h.kc.scopeHolders("claim-tier"); !slices.Equal(got, []string{"app-b"}) {
		t.Errorf("after tier to B the scope is on %v", got)
	}

	// No ClaimApps: every chosen client is refused, and a claim with none
	// still passes.
	d := h.requests.d
	d.ClaimApps = nil
	bare, err := NewRequests(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"app-a", "app-b"} {
		_, err := bare.Request(t.Context(), adminSubmitter, "sid", claimRequest("team", ClaimText, c))
		refusedAs(t, "no ClaimApps, "+c, err, "claim_app_unknown", sentenceClaimAppKnown)
	}
	if ans, err := bare.Request(t.Context(), adminSubmitter, "sid", claimRequest("team", ClaimText)); err != nil || ans.Job == nil {
		t.Errorf("no ClaimApps, no client: %+v, %v", ans, err)
	}

	// The step refuses too, reading the apps with the lock held. The Job
	// the no-client request started is done before the observer is set.
	h.runner.Wait()
	unlocked := 0
	h.apps.mu.Lock()
	h.apps.observe = func() {
		if h.lock.mu.TryLock() {
			h.lock.mu.Unlock()
			unlocked++
		}
	}
	h.apps.mu.Unlock()
	before := len(h.log.only("put-profile"))
	r := h.operatorSpec(t, adminSubmitter, KindDefineClaim, `{"name":"tier","kind":"text","clients":["app-a"]}`)
	if r.job.Status != jobs.StatusFailed || r.job.Error != reserved || len(h.log.only("put-profile")) != before {
		t.Errorf("POST /api/jobs tier to A: %s %q", r.job.Status, r.job.Error)
	}
	if r := h.operatorSpec(t, adminSubmitter, KindDefineClaim, `{"name":"tier","kind":"text","clients":["app-z"]}`); r.job.Error != sentenceClaimAppKnown {
		t.Errorf("POST /api/jobs tier to Z: %s %q", r.job.Status, r.job.Error)
	}
	if unlocked != 0 {
		t.Errorf("the step read the apps %d times with the accounts lock free", unlocked)
	}
}

// TC-1021-07: define_claim writes the definition, then puts its scope on
// each chosen app's client and takes it off every other listed app's; a
// 404 on that removal counts as removed; a read-back that differs is
// sentenceNotKept; an Admin API error is sentenceDefinition; a ClaimApps
// read that fails is sentenceCheck at the step and an error (not a
// refusal) on request.
func TestClaims_TC1021_07_ClientScopes(t *testing.T) {
	h := appsHarness(t)
	if r := h.run(t, adminSubmitter, KindDefineClaim, ClaimSpec{Name: "team", Kind: ClaimText, Clients: []string{"app-b"}}, false, ""); r.job.Status != jobs.StatusSucceeded {
		t.Fatalf("team to B: %s %q", r.job.Status, r.job.Error)
	}
	start := len(h.log.all())
	r := h.run(t, adminSubmitter, KindDefineClaim, ClaimSpec{Name: "team", Kind: ClaimText, Clients: []string{"app-a"}}, false, "")
	if r.job.Status != jobs.StatusSucceeded {
		t.Fatalf("team to A: %s %q", r.job.Status, r.job.Error)
	}
	calls := h.log.all()[start:]
	put, on, off := index(calls, "put-profile"), index(calls, "scope-on:app-a"), index(calls, "scope-off:app-b")
	if put < 0 || on < put || off < put {
		t.Errorf("the order: %v", calls)
	}
	if got := h.kc.scopeHolders("claim-team"); !slices.Equal(got, []string{"app-a"}) {
		t.Errorf("after team to A the scope is on %v", got)
	}
	// B holds no scope now: its removal answers 404, which counts.
	if r := h.run(t, adminSubmitter, KindDefineClaim, ClaimSpec{Name: "team", Kind: ClaimText, Clients: []string{"app-a"}}, false, ""); r.job.Status != jobs.StatusSucceeded {
		t.Errorf("a removal answering 404: %s %q", r.job.Status, r.job.Error)
	}
	// Chosen for both, then for none.
	if r := h.run(t, adminSubmitter, KindDefineClaim, ClaimSpec{Name: "team", Kind: ClaimText, Clients: []string{"app-a", "app-b"}}, false, ""); r.job.Status != jobs.StatusSucceeded ||
		!slices.Equal(h.kc.scopeHolders("claim-team"), []string{"app-a", "app-b"}) {
		t.Errorf("team to both: %s %q, on %v", r.job.Status, r.job.Error, h.kc.scopeHolders("claim-team"))
	}
	if r := h.run(t, adminSubmitter, KindDefineClaim, ClaimSpec{Name: "team", Kind: ClaimText}, false, ""); r.job.Status != jobs.StatusSucceeded ||
		len(h.kc.scopeHolders("claim-team")) != 0 {
		t.Errorf("team to none: %s %q, on %v", r.job.Status, r.job.Error, h.kc.scopeHolders("claim-team"))
	}

	h.kc.mu.Lock()
	h.kc.defs.dropScopePut = true
	h.kc.mu.Unlock()
	if r := h.run(t, adminSubmitter, KindDefineClaim, ClaimSpec{Name: "team", Kind: ClaimText, Clients: []string{"app-a"}}, false, ""); r.job.Error != sentenceNotKept {
		t.Errorf("a scope not kept: %s %q", r.job.Status, r.job.Error)
	}
	h.kc.mu.Lock()
	h.kc.defs.dropScopePut = false
	h.kc.mu.Unlock()

	h.kc.fail = func(method, path string) error {
		if method == http.MethodPut && strings.Contains(path, "/default-client-scopes/") {
			return errors.New("identity down")
		}
		return nil
	}
	if r := h.run(t, adminSubmitter, KindDefineClaim, ClaimSpec{Name: "team", Kind: ClaimText, Clients: []string{"app-a"}}, false, ""); r.job.Error != sentenceDefinition {
		t.Errorf("an Admin API error: %s %q", r.job.Status, r.job.Error)
	}
	h.kc.fail = nil

	h.apps.fail(errors.New("tiles unreadable"))
	if r := h.run(t, adminSubmitter, KindDefineClaim, ClaimSpec{Name: "team", Kind: ClaimText}, false, ""); r.job.Error != sentenceCheck {
		t.Errorf("a ClaimApps read failing at the step: %s %q", r.job.Status, r.job.Error)
	}
	n := h.jobCount(t)
	_, err := h.requests.Request(t.Context(), adminSubmitter, "sid", claimRequest("team", ClaimText))
	var dr *DefinitionRefused
	if err == nil || errors.As(err, &dr) || h.jobCount(t) != n {
		t.Errorf("a ClaimApps read failing on request: %v, %d jobs (was %d)", err, h.jobCount(t), n)
	}
	for _, rec := range h.clog.Records() {
		for _, who := range []string{target, adminA} {
			if strings.Contains(fmt.Sprint(rec), who) {
				t.Errorf("a record names an account: %v", rec)
			}
		}
	}
}

// claimDefsHarness is a harness whose profile declares a claim of each
// kind, with and without allowed values.
func claimDefsHarness(t *testing.T) (*changeHarness, []ClaimDef) {
	t.Helper()
	h := appsHarness(t)
	defs := []ClaimDef{
		{Name: "c_text", Kind: ClaimText},
		{Name: "c_text_v", Kind: ClaimText, Values: []string{"gold", "silver"}},
		{Name: "c_list", Kind: ClaimList},
		{Name: "c_list_v", Kind: ClaimList, Values: []string{"a", "b"}},
		{Name: "c_bool", Kind: ClaimBoolean},
		{Name: "c_num", Kind: ClaimNumber},
		{Name: "c_num_v", Kind: ClaimNumber, Values: []string{"1", "2"}},
	}
	for _, d := range defs {
		if r := h.run(t, adminSubmitter, KindDefineClaim, ClaimSpec{Name: d.Name, Kind: d.Kind, Values: d.Values}, false, ""); r.job.Status != jobs.StatusSucceeded {
			t.Fatalf("define_claim %s: %q", d.Name, r.job.Error)
		}
	}
	return h, defs
}

// ClaimDefs reads back every kind profileAttribute writes as itself,
// allowed values included; an attribute of no kind Rasputin writes is an
// error.
func TestClaims_ClaimDefsReadBack(t *testing.T) {
	h, want := claimDefsHarness(t)
	got, err := h.defUsers.ClaimDefs(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("ClaimDefs: %+v", got)
	}
	for i := range want {
		if got[i].Name != want[i].Name || got[i].Kind != want[i].Kind || !slices.Equal(got[i].Values, want[i].Values) {
			t.Errorf("ClaimDefs[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
	h.kc.mu.Lock()
	attrs, _ := h.kc.defs.profile["attributes"].([]any)
	h.kc.defs.profile["attributes"] = append(attrs, map[string]any{"name": "claim_odd", "validations": map[string]any{}})
	h.kc.mu.Unlock()
	if _, err := h.defUsers.ClaimDefs(t.Context()); err == nil {
		t.Error("an attribute of no known kind was read as a claim")
	}
}

// TC-1021-09: ClaimsReader returns the claims with the apps receiving each,
// the apps, the fixed names (built in, then each app's reserved ones) and
// the values held; any read that fails is an error with its cause and no
// result. The constructors refuse a nil collaborator.
func TestClaims_TC1021_09_Reader(t *testing.T) {
	h, _ := claimDefsHarness(t)
	if r := h.run(t, adminSubmitter, KindDefineClaim, ClaimSpec{Name: "team", Kind: ClaimList, Clients: []string{"app-b"}}, false, ""); r.job.Status != jobs.StatusSucceeded {
		t.Fatalf("team: %q", r.job.Error)
	}
	if r := h.run(t, adminSubmitter, KindSetClaims, AccountSpec{AccountID: target}, false, `{"team":["blue","red"]}`); r.job.Status != jobs.StatusSucceeded {
		t.Fatalf("set_claims: %q", r.job.Error)
	}
	rd, err := NewClaimsReader(h.defUsers, h.apps)
	if err != nil {
		t.Fatal(err)
	}
	got, err := rd.Read(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(got.Claims, func(c ClaimRow) bool { return c.Name == "team" })
	if len(got.Claims) != 8 || i < 0 || got.Claims[i].Kind != ClaimList || !slices.Equal(got.Claims[i].Clients, []string{"app-b"}) {
		t.Errorf("claims: %+v", got.Claims)
	}
	if j := slices.IndexFunc(got.Claims, func(c ClaimRow) bool { return c.Name == "c_bool" }); j < 0 || got.Claims[j].Clients == nil || got.Claims[j].Values == nil {
		t.Errorf("an unsent claim's lists are null: %+v", got.Claims)
	}
	if !slices.Equal(got.Apps, []ClaimAppRow{{ClientID: "app-a", Name: "Ledger"}, {ClientID: "app-b", Name: "Notes"}}) {
		t.Errorf("apps: %+v", got.Apps)
	}
	wantFixed := []FixedClaim{{Name: "preferred_username"}, {Name: "name"}, {Name: "email"}, {Name: "groups"}, {Name: "tier", App: "Ledger"}}
	if !slices.Equal(got.Fixed, wantFixed) {
		t.Errorf("fixed: %+v", got.Fixed)
	}
	if !slices.Equal(got.Held[target]["team"], []string{"blue", "red"}) || len(got.Held[adminA]) != 0 {
		t.Errorf("held: %+v", got.Held)
	}

	fails := map[string]func(){
		"claims": func() {
			h.kc.fail = func(method, path string) error {
				if strings.HasSuffix(path, "/users/profile") {
					return errors.New("down")
				}
				return nil
			}
		},
		"claims (scopes)": func() {
			h.kc.fail = func(method, path string) error {
				if strings.HasSuffix(path, "/default-client-scopes") {
					return errors.New("down")
				}
				return nil
			}
		},
		"claims (listing)": func() {
			h.kc.fail = func(method, path string) error {
				if strings.HasPrefix(path, "/users?") {
					return errors.New("down")
				}
				return nil
			}
		},
		"claim_apps": func() { h.apps.fail(errors.New("down")) },
	}
	for name, fail := range fails {
		fail()
		out, err := rd.Read(t.Context())
		var re *ReadError
		cause, _, _ := strings.Cut(name, " ")
		if !errors.As(err, &re) || re.Cause != cause || out.Claims != nil || out.Held != nil {
			t.Errorf("%s: %+v, %v", name, out, err)
		}
		h.kc.fail = nil
		h.apps.fail(nil)
	}

	if _, err := NewClaimsReader(nil, h.apps); err == nil {
		t.Error("NewClaimsReader took a nil users")
	}
	if _, err := NewClaimsReader(h.defUsers, nil); err == nil {
		t.Error("NewClaimsReader took a nil apps")
	}
	if _, err := h.changes.DefinitionWorkflows(h.defUsers, nil, h.groupAppSrc); err == nil {
		t.Error("DefinitionWorkflows took a nil apps")
	}
	if _, err := h.changes.DefinitionWorkflows(nil, h.apps, h.groupAppSrc); err == nil {
		t.Error("DefinitionWorkflows took a nil users")
	}
	if got, err := (NoClaimApps{}).ClaimApps(context.Background()); err != nil || got != nil {
		t.Errorf("NoClaimApps: %v, %v", got, err)
	}
}
