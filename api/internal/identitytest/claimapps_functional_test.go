package identitytest

// Identity 6.3's claims and group deletes against the real identity service
// (geekdojo/geekdojo-brain#1021): inside TestConsole_AgainstPinnedKeycloak,
// on the accounts rig, with the definitions' workflows, Requests and Acks as
// main wires them, and a ClaimApps fixture in place of main's empty list.
// TC-1021-03, TC-1021-08 and TC-1021-11.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// rigClaimApps is the rig's ClaimApps, switchable: main's lists no app
// until Identity 7.4, so the cases name fixture clients here.
type rigClaimApps struct {
	mu   sync.Mutex
	apps []accounts.ClaimApp
}

func (a *rigClaimApps) ClaimApps(context.Context) ([]accounts.ClaimApp, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.apps), nil
}

func (a *rigClaimApps) set(apps ...accounts.ClaimApp) {
	a.mu.Lock()
	a.apps = apps
	a.mu.Unlock()
}

// exampleTokens is the ID token and the userinfo the identity service would
// issue the account sub through the client with internal id client, from
// its own mappers (evaluate-scopes), for a client no door signs in through.
func (r *accountsRig) exampleTokens(t *testing.T, client, sub string) (map[string]any, map[string]any) {
	t.Helper()
	api := r.admin(t)
	q := "?scope=openid&userId=" + url.QueryEscape(sub)
	out := func(kind string) map[string]any {
		_, b := api.must(http.StatusOK, http.MethodGet, "/clients/"+client+"/evaluate-scopes/"+kind+q, nil)
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		return m
	}
	return out("generate-example-id-token"), out("generate-example-userinfo")
}

// scopeOn is the clients, of ids, whose default scopes hold the scope name.
func (r *accountsRig) scopeOn(t *testing.T, name string, ids map[string]string) []string {
	t.Helper()
	api := r.admin(t)
	var on []string
	for cid, id := range ids {
		_, b := api.must(http.StatusOK, http.MethodGet, "/clients/"+id+"/default-client-scopes", nil)
		var scopes []struct{ Name string }
		if err := json.Unmarshal(b, &scopes); err != nil {
			t.Fatal(err)
		}
		if slices.ContainsFunc(scopes, func(s struct{ Name string }) bool { return s.Name == name }) {
			on = append(on, cid)
		}
	}
	slices.Sort(on)
	return on
}

// tc1021 is Identity 6.3's cases, one t.Run line in the rig's list.
func (r *accountsRig) tc1021(t *testing.T) {
	t.Run("TC-1021-08 claims read back", r.tc1021ClaimsRead)
	t.Run("TC-1021-03 a claim reaches only the chosen apps", r.tc1021ChosenApps)
	t.Run("TC-1021-11 a group delete confirmed", r.tc1021DeleteGroup)
}

// TC-1021-03: a claim reaches only the chosen apps' tokens. Defined for the
// test app, a person's ID token and userinfo from a real sign-in there
// carry it; the second fixture client's and the console's carry no such
// key. Redefined for the second client, the presence swaps, and the console
// still carries none.
func (r *accountsRig) tc1021ChosenApps(t *testing.T) {
	const claim, second = "tc1021_team", "rasputin-test-claims"
	api := r.admin(t)
	api.must(http.StatusCreated, http.MethodPost, "/clients", map[string]any{
		"clientId": second, "enabled": true, "publicClient": true, "protocol": "openid-connect",
		"standardFlowEnabled": true, "redirectUris": []string{callbackOn(AppSiteHost)},
	})
	secondID, _ := api.clientRep(second)
	appID, _ := api.clientRep(doorTestApp)
	consoleID, _ := api.clientRep(baselineConsole)
	r.claimApps.set(accounts.ClaimApp{ClientID: doorTestApp, Name: "Test app"}, accounts.ClaimApp{ClientID: second, Name: "Second app"})
	// Deferred, not t.Cleanup: the Admin API and the Jobs use t.Context(),
	// which ends before a cleanup runs.
	defer func() {
		r.claimApps.set()
		r.admin(t).do(http.MethodDelete, "/clients/"+secondID, nil)
	}()
	define := func(client string) {
		t.Helper()
		succeeded(t, "define_claim to "+client, r.submitted(t, r.actor, accounts.KindDefineClaim,
			`{"name":"`+claim+`","kind":"text","clients":["`+client+`"]}`, ""))
	}
	define(doorTestApp)
	defer func() {
		if j := r.submitted(t, r.actor, accounts.KindDeleteClaim, spec("name", claim), ""); j.Status != jobs.StatusSucceeded {
			t.Errorf("delete_claim after the case: %s %q", j.Status, j.Error)
		}
	}()
	const name = "acct-1021-team"
	id, pw := r.household(t, name)
	succeeded(t, "set_claims", r.submitted(t, r.actor, accounts.KindSetClaims, spec("accountId", id), `{"`+claim+`":["blue"]}`))
	ids := map[string]string{doorTestApp: appID, second: secondID, baselineConsole: consoleID}
	carries := func(m map[string]any) bool { _, ok := m[claim]; return ok }

	if on := r.scopeOn(t, "claim-"+claim, ids); !slices.Equal(on, []string{doorTestApp}) {
		t.Errorf("chosen the test app: the scope is on %v", on)
	}
	idt, info := r.appClaims(t, name, pw)
	if idt[claim] != "blue" || info[claim] != "blue" {
		t.Errorf("the test app's ID token %v and userinfo %v, want %s blue", idt[claim], info[claim], claim)
	}
	for _, c := range []string{second, baselineConsole} {
		if idt, info := r.exampleTokens(t, ids[c], id); carries(idt) || carries(info) {
			t.Errorf("%s's tokens carry %s: %v, %v", c, claim, idt[claim], info[claim])
		}
	}

	define(second)
	if on := r.scopeOn(t, "claim-"+claim, ids); !slices.Equal(on, []string{second}) {
		t.Errorf("chosen the second client: the scope is on %v", on)
	}
	if idt, info := r.appClaims(t, name, pw); carries(idt) || carries(info) {
		t.Errorf("after the swap the test app's tokens carry %s: %v, %v", claim, idt[claim], info[claim])
	}
	if idt, info := r.exampleTokens(t, secondID, id); idt[claim] != "blue" || info[claim] != "blue" {
		t.Errorf("after the swap the second client's ID token %v and userinfo %v", idt[claim], info[claim])
	}
	if idt, info := r.exampleTokens(t, consoleID, id); carries(idt) || carries(info) {
		t.Errorf("after the swap the console's tokens carry %s", claim)
	}
}

// TC-1021-08: ClaimsReader reads back, from the pinned identity service's
// user profile, each claim kind as defined, with its allowed values; a
// claim defined as the previous release did (no clients) with no clients;
// the built-in names under fixed; and the fixture person's values under
// held.
func (r *accountsRig) tc1021ClaimsRead(t *testing.T) {
	defs := []struct {
		name, kind string
		values     []string
	}{
		{"tc1021_text", accounts.ClaimText, nil},
		{"tc1021_text_v", accounts.ClaimText, []string{"gold", "silver"}},
		{"tc1021_list", accounts.ClaimList, nil},
		{"tc1021_list_v", accounts.ClaimList, []string{"a", "b"}},
		{"tc1021_bool", accounts.ClaimBoolean, nil},
		{"tc1021_num", accounts.ClaimNumber, nil},
		{"tc1021_num_v", accounts.ClaimNumber, []string{"1", "2"}},
	}
	for _, d := range defs {
		body, _ := json.Marshal(accounts.ClaimSpec{Name: d.name, Kind: d.kind, Values: d.values})
		succeeded(t, "define_claim "+d.name, r.submitted(t, r.actor, accounts.KindDefineClaim, string(body), ""))
		defer func() {
			if j := r.submitted(t, r.actor, accounts.KindDeleteClaim, spec("name", d.name), ""); j.Status != jobs.StatusSucceeded {
				t.Errorf("delete_claim %s after the case: %s %q", d.name, j.Status, j.Error)
			}
		}()
	}
	id, _ := r.household(t, "acct-1021-claims")
	succeeded(t, "set_claims", r.submitted(t, r.actor, accounts.KindSetClaims, spec("accountId", id),
		`{"tc1021_list_v":["a","b"],"tc1021_bool":["true"],"tc1021_num":["7"]}`))

	rd, err := accounts.NewClaimsReader(r.users, r.claimApps)
	if err != nil {
		t.Fatal(err)
	}
	got, err := rd.Read(t.Context())
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	for _, d := range defs {
		i := slices.IndexFunc(got.Claims, func(c accounts.ClaimRow) bool { return c.Name == d.name })
		if i < 0 {
			t.Errorf("%s is missing from %+v", d.name, got.Claims)
			continue
		}
		c := got.Claims[i]
		want := d.values
		if want == nil {
			want = []string{}
		}
		if c.Kind != d.kind || !slices.Equal(c.Values, want) || len(c.Clients) != 0 {
			t.Errorf("%s read back as %+v, want kind %s values %v and no clients", d.name, c, d.kind, want)
		}
	}
	for _, n := range []string{"preferred_username", "name", "email", "groups"} {
		if !slices.Contains(got.Fixed, accounts.FixedClaim{Name: n}) {
			t.Errorf("fixed %+v lacks %s", got.Fixed, n)
		}
	}
	held := got.Held[id]
	if !slices.Equal(held["tc1021_list_v"], []string{"a", "b"}) || !slices.Equal(held["tc1021_bool"], []string{"true"}) ||
		!slices.Equal(held["tc1021_num"], []string{"7"}) {
		t.Errorf("held %+v", held)
	}
}

// TC-1021-11: deleting a group holding one fixture person answers a
// confirmation reading "1 person is in this group. …" from the pinned
// identity service's members read; with its token the Job deletes the
// group. (The empty group's delete with no confirmation is groups'.)
func (r *accountsRig) tc1021DeleteGroup(t *testing.T) {
	j := r.submitted(t, r.actor, accounts.KindDefineGroup, spec("name", "TC1021 Kids"), "")
	succeeded(t, "define_group", j)
	steps, err := r.ledger.ListSteps(t.Context(), j.ID)
	if err != nil || len(steps) != 1 {
		t.Fatalf("define_group's steps: %v, %v", steps, err)
	}
	var o struct{ GroupID string }
	if err := json.Unmarshal(steps[0].Result, &o); err != nil || o.GroupID == "" {
		t.Fatalf("define_group's outcome %s", steps[0].Result)
	}
	id, _ := r.household(t, "acct-1021-kid")
	succeeded(t, "set_groups", r.submitted(t, r.actor, accounts.KindSetGroups, `{"accountId":"`+id+`","groupIds":["`+o.GroupID+`"]}`, ""))

	in := accounts.RequestInput{Kind: accounts.KindDeleteGroup, Spec: json.RawMessage(spec("groupId", o.GroupID))}
	ans, err := r.requests.Request(t.Context(), r.actor.Submitter(), r.actor.Session.SID, in)
	if err != nil || ans.Confirm == nil || ans.Job != nil ||
		ans.Confirm.Sentence != "1 person is in this group. Deleting it takes them out of it." {
		t.Fatalf("delete_group of a group with one member: %+v, %v", ans, err)
	}
	in.StateToken = ans.Confirm.Token
	ans, err = r.requests.Request(t.Context(), r.actor.Submitter(), r.actor.Session.SID, in)
	if err != nil || ans.Job == nil {
		t.Fatalf("delete_group with its token: %+v, %v", ans, err)
	}
	succeeded(t, "delete_group", r.job(t, ans.Job.ID))
	if code, _, _ := r.admin(t).do(http.MethodGet, "/groups/"+o.GroupID, nil); code != http.StatusNotFound {
		t.Errorf("after delete_group the group answers %d", code)
	}
}
