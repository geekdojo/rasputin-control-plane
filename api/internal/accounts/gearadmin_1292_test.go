package accounts

import (
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// The retired gear administrator grant (geekdojo/geekdojo-brain#1292).

const sentenceUnknownNetwork = "That network access doesn't exist."

// olderInsert is an older release's designations INSERT: it names the
// network column and not the roles column.
const olderInsert = `INSERT INTO designations (sub, console_role, app_role, network, reason, created_at) VALUES (?, ?, ?, ?, ?, ?)`

// olderRows writes TC-1292-06's three rows the way an older release did:
// network-only, console admin plus network, and app admin plus network.
func olderRows(t *testing.T, d *Designations) {
	t.Helper()
	for _, r := range [][]any{
		{"net", "", "", "gear-admin", "grant", 1},
		{"con", "admin", "", "gear-admin", "grant", 2},
		{"app", "", "admin", "gear-admin", "reset", 3},
	} {
		if _, err := d.db.ExecContext(t.Context(), olderInsert, r...); err != nil {
			t.Fatal(err)
		}
	}
}

// rawRow is a designation row's columns as stored.
type rawRow struct {
	console, app, network, reason string
	roles                         sql.NullString
	created                       int64
}

func rawRows(t *testing.T, d *Designations) map[string]rawRow {
	t.Helper()
	rows, err := d.db.QueryContext(t.Context(), `SELECT sub, console_role, app_role, network, reason, roles, created_at FROM designations`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]rawRow{}
	for rows.Next() {
		var sub string
		var r rawRow
		if err := rows.Scan(&sub, &r.console, &r.app, &r.network, &r.reason, &r.roles, &r.created); err != nil {
			t.Fatal(err)
		}
		out[sub] = r
	}
	return out
}

// unknownNetwork asserts r failed at the change step with the unknown
// network refusal, wrote nothing to the identity service, recorded no
// designation and ran no network_change step.
func unknownNetwork(t *testing.T, id string, h *changeHarness, r result, sub string) {
	t.Helper()
	if r.job.Status != jobs.StatusFailed || r.job.Error != sentenceUnknownNetwork {
		t.Errorf("%s: job %s %q, want failed with %q", id, r.job.Status, r.job.Error, sentenceUnknownNetwork)
	}
	if w := h.writes(); len(w) != 0 {
		t.Errorf("%s: identity writes %v, want none", id, w)
	}
	if x, ok := h.designation(t, sub); ok {
		t.Errorf("%s: a designation was written: %+v", id, x)
	}
	if n := r.names(); len(n) == 0 || n[len(n)-1] != StepChange {
		t.Errorf("%s: steps %v, want none after change", id, n)
	}
	recs := h.clog.Matching(slog.LevelWarn, "change: failed")
	if len(recs) == 0 {
		t.Fatalf("%s: no change: failed record", id)
	}
	if code, _ := logkittest.Attr(recs[len(recs)-1], "code"); code != "unknown_network" {
		t.Errorf("%s: refusal code %q, want unknown_network", id, code)
	}
}

// TC-1292-03: set_network carrying gear-admin, through the request door and
// as a job queued before the upgrade, asks for no fresh sign-in and fails
// unknown_network with nothing written.
func TestChanges_TC1292_03_GearAdminRefused(t *testing.T) {
	h := newChangeHarness(t)
	h.kc.add(person{sub: "t", name: "t", email: "t@example.invalid", enabled: true, network: []string{"join"}, creds: []string{"password"}, actions: []any{}})
	ans, err := h.confirmed(t, adminSubmitter, "sid", RequestInput{Kind: KindSetNetwork, Spec: json.RawMessage(`{"accountId":"t","grants":["join","gear-admin"]}`)})
	if err != nil || ans.Fresh != nil || ans.Job == nil {
		t.Fatalf("Request: %+v, %v; want a job and no fresh sign-in", ans, err)
	}
	h.runner.Wait()
	unknownNetwork(t, "request", h, h.result(t, ans.Job.ID), "t")

	h = newChangeHarness(t)
	h.kc.add(person{sub: "t", name: "t", email: "t@example.invalid", enabled: true, network: []string{"join"}, creds: []string{"password"}, actions: []any{}})
	unknownNetwork(t, "queued", h, h.run(t, adminSubmitter, KindSetNetwork, NetworkSpec{AccountID: "t", Grants: []string{"gear-admin"}}, false, ""), "t")
	if got := h.attr("t", AttrNetwork); got != "join" {
		t.Errorf("queued: network %q, want join", got)
	}
}

// TC-1292-04: on an account with a required action pending, gear-admin is
// refused with no designation, and gear-read is applied, never designated.
func TestChanges_TC1292_04_NetworkNeverDesignates(t *testing.T) {
	h := newChangeHarness(t)
	h.kc.add(person{sub: "p", name: "p", email: "p@example.invalid", enabled: true, creds: []string{"password"}, actions: []any{"CONFIGURE_TOTP"}})
	unknownNetwork(t, "gear-admin", h, h.run(t, adminSubmitter, KindSetNetwork, NetworkSpec{AccountID: "p", Grants: []string{"gear-admin"}}, true, ""), "p")
	if got := h.attr("p", AttrNetwork); got != "" {
		t.Errorf("network %q after a refusal", got)
	}
	r := h.run(t, adminSubmitter, KindSetNetwork, NetworkSpec{AccountID: "p", Grants: []string{"gear-read"}}, false, "")
	if r.job.Status != jobs.StatusSucceeded || r.out(StepChange)["outcome"] != outcomeApplied || h.attr("p", AttrNetwork) != "gear-read" {
		t.Errorf("gear-read: job %s %q, outcome %v, network %q", r.job.Status, r.job.Error, r.out(StepChange)["outcome"], h.attr("p", AttrNetwork))
	}
	if x, ok := h.designation(t, "p"); ok {
		t.Errorf("gear-read was designated: %+v", x)
	}
}

// TC-1292-06: rows an older release stored with network gear-admin give no
// network before Normalize: no read carries it, a network-only row names no
// role, the Observer submits nothing for it, and the grant of the console
// admin row writes no network grant.
func TestDesignations_TC1292_06_OlderNetworkGivesNothing(t *testing.T) {
	h := newChangeHarness(t)
	olderRows(t, h.designations)
	for _, sub := range []string{"net", "con", "app"} {
		x, ok := h.designation(t, sub)
		if !ok {
			t.Fatalf("%s: no row", sub)
		}
		if b, _ := json.Marshal(x); strings.Contains(string(b), "gear-admin") {
			t.Errorf("%s: the read carries the retired grant: %s", sub, b)
		}
	}
	if x, _ := h.designation(t, "net"); x.Valid() == nil || x.Valid().Error() != "accounts: a designation names no role" {
		t.Errorf("network-only row Valid = %v, want names no role", x.Valid())
	}
	runner := &countRunner{}
	log, rec := logkittest.New()
	o, err := NewObserver(ObserverDeps{Designations: h.designations, Facts: gFacts{&grantRig{facts: authz.AccountFacts{Sub: "net", Enabled: true}}},
		Runner: runner, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	o.SignedIn(t.Context(), "net")
	warns := rec.Matching(slog.LevelWarn, "")
	if runner.n != 0 || len(warns) != 1 {
		t.Fatalf("Observer: %d submissions, %d WARNs, want 0 and 1", runner.n, len(warns))
	}
	if ev, _ := logkittest.Attr(warns[0], "event"); ev != "accounts.designation.check_failed" {
		t.Errorf("Observer WARN event %q", ev)
	}
	h.kc.add(person{sub: "con", name: "con", email: "con@example.invalid", enabled: true, network: []string{"join"}, creds: completeCreds, actions: []any{}})
	if r := h.grant(t, "con"); r.job.Status != jobs.StatusSucceeded || !slices.Equal(h.consoleOf("con"), []string{"admin"}) {
		t.Errorf("grant: %s %q, console %v", r.job.Status, r.job.Error, h.consoleOf("con"))
	}
	if got := h.attr("con", AttrNetwork); got != "join" || index(h.writes(), "set-rasputin_network") >= 0 {
		t.Errorf("the grant wrote a network grant: network %q, writes %v", got, h.writes())
	}
}

// TC-1292-07: Normalize clears the retired network column, deleting a row
// that then holds no role, and changes nothing else.
func TestDesignations_TC1292_07_NormalizeClearsRetired(t *testing.T) {
	d, _ := openDesignations(t)
	olderRows(t, d)
	// A normal row of this release: '' network, roles column as read.
	if err := d.ChooseRoles(t.Context(), "fine", []string{"viewer"}); err != nil {
		t.Fatal(err)
	}
	before := rawRows(t, d)
	n, err := d.Normalize(t.Context())
	if err != nil || n != 3 {
		t.Fatalf("Normalize = %d, %v, want 3", n, err)
	}
	after := rawRows(t, d)
	if _, ok := after["net"]; ok {
		t.Error("the network-only row is still there")
	}
	for _, sub := range []string{"con", "app"} {
		b, a := before[sub], after[sub]
		if a.network != "" || a.console != b.console || a.app != b.app || a.reason != b.reason || a.created != b.created {
			t.Errorf("%s: %+v, was %+v", sub, a, b)
		}
	}
	if r := after["con"].roles; r.String != `["admin"]` {
		t.Errorf("con roles %v", r)
	}
	if after["fine"] != before["fine"] {
		t.Errorf("a normal row was written: %+v to %+v", before["fine"], after["fine"])
	}
	if n, err := d.Normalize(t.Context()); n != 0 || err != nil {
		t.Errorf("a second Normalize = %d, %v", n, err)
	}
	fresh, _ := openDesignations(t)
	if n, err := fresh.Normalize(t.Context()); n != 0 || err != nil {
		t.Errorf("a fresh table's Normalize = %d, %v", n, err)
	}
}

// TC-1292-08: this release writes an empty network column, an older
// release's INSERT still succeeds, and this release reads its own row.
func TestDesignations_TC1292_08_RollbackCompatible(t *testing.T) {
	d, _ := openDesignations(t)
	if err := d.ChooseRoles(t.Context(), "r", []string{"admin"}); err != nil {
		t.Fatal(err)
	}
	if err := d.Choose(t.Context(), "a", LevelApp, string(AppAdmin)); err != nil {
		t.Fatal(err)
	}
	rows := rawRows(t, d)
	for _, sub := range []string{"r", "a"} {
		if rows[sub].network != "" {
			t.Errorf("%s: network %q, want ''", sub, rows[sub].network)
		}
	}
	if _, err := d.db.ExecContext(t.Context(), olderInsert, "old", "viewer", "", "", "grant", 9); err != nil {
		t.Errorf("an older release's INSERT: %v", err)
	}
	if x, ok, err := d.Get(t.Context(), "r"); err != nil || !ok || x.ConsoleRole != "admin" {
		t.Errorf("Get = %+v %v %v", x, ok, err)
	}
}

// clearFixture is TC-1292-09's accounts: each with an app role and a
// network verifier besides its grants.
func clearFixture(t *testing.T) (*fakeKC, *Users) {
	t.Helper()
	kc, u := harnessUsers(t)
	for sub, grants := range map[string][]string{
		"both": {"gear-read", "gear-admin"}, "alone": {"gear-admin"}, "join": {"join", "gear-admin"}, "kept": {"join"}, "none": nil,
	} {
		kc.add(person{sub: sub, name: sub, email: sub + "@example.invalid", enabled: true, appRole: "user", network: grants})
		kc.users[sub].rep["attributes"].(map[string]any)[flows.AttrNetworkVerifier] = []any{"$argon2id$" + sub}
	}
	return kc, u
}

// puts are the user PUTs the fake was sent, by account.
func (k *fakeKC) puts() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out []string
	for _, r := range k.reqs {
		if r.method == http.MethodPut && strings.Count(r.path, "/") == 2 && strings.HasPrefix(r.path, "/users/") {
			out = append(out, strings.TrimPrefix(r.path, "/users/"))
		}
	}
	return out
}

// TC-1292-09: ClearNetworkGrant removes the grant and nothing else, never
// replacing it, and writes only the accounts that held it.
func TestUsers_TC1292_09_ClearNetworkGrant(t *testing.T) {
	kc, u := clearFixture(t)
	n, err := u.ClearNetworkGrant(t.Context(), authz.RetiredNetworkLevel)
	if err != nil || n != 3 {
		t.Fatalf("ClearNetworkGrant = %d, %v, want 3", n, err)
	}
	for sub, want := range map[string]string{"both": "gear-read", "alone": "", "join": "join", "kept": "join", "none": ""} {
		kc.mu.Lock()
		attrs := kc.users[sub].rep["attributes"]
		kc.mu.Unlock()
		if got := attrOf(attrs, AttrNetwork); got != want {
			t.Errorf("%s: network %q, want %q", sub, got, want)
		}
		if attrOf(attrs, AttrAppRole) != "user" || attrOf(attrs, flows.AttrNetworkVerifier) != "$argon2id$"+sub {
			t.Errorf("%s: another attribute changed: %v", sub, attrs)
		}
	}
	if _, has := kc.users["alone"].rep["attributes"].(map[string]any)[AttrNetwork]; has {
		t.Error("alone: the attribute is still there")
	}
	if p := kc.puts(); len(p) != 3 || slices.Contains(p, "kept") || slices.Contains(p, "none") {
		t.Errorf("PUTs %v, want the three holders only", p)
	}
}

// TC-1292-10: ClearNetworkGrant's failures end it with an error: a listing
// that fails or fills a page writes nothing, a failed PUT stops the run, a
// read-back that differs is ErrNotKept, and a rerun clears the rest.
func TestUsers_TC1292_10_ClearNetworkGrantFailures(t *testing.T) {
	kc, u := clearFixture(t)
	down := errors.New("down")
	kc.fail = func(method, path string) error {
		if method == http.MethodGet && strings.HasPrefix(path, "/users?") {
			return down
		}
		return nil
	}
	if _, err := u.ClearNetworkGrant(t.Context(), authz.RetiredNetworkLevel); !errors.Is(err, down) || len(kc.puts()) != 0 {
		t.Errorf("a failed listing: %v, PUTs %v", err, kc.puts())
	}
	kc.fail = nil

	// A PUT that fails stops the run; the accounts after it are not written.
	var putN int
	kc.fail = func(method, path string) error {
		if method == http.MethodPut && strings.HasPrefix(path, "/users/") {
			if putN++; putN == 2 {
				return down
			}
		}
		return nil
	}
	n, err := u.ClearNetworkGrant(t.Context(), authz.RetiredNetworkLevel)
	if !errors.Is(err, down) || n != 1 || putN != 2 {
		t.Errorf("a failed PUT: %d, %v, %d PUTs tried; want 1 written and the run stopped", n, err, putN)
	}
	kc.fail = nil
	if n, err := u.ClearNetworkGrant(t.Context(), authz.RetiredNetworkLevel); err != nil || n != 2 {
		t.Errorf("the rerun = %d, %v, want the other 2", n, err)
	}
	if n, err := u.ClearNetworkGrant(t.Context(), authz.RetiredNetworkLevel); err != nil || n != 0 {
		t.Errorf("a third run = %d, %v, want 0", n, err)
	}

	kc, u = clearFixture(t)
	kc.keepNothing = true
	if _, err := u.ClearNetworkGrant(t.Context(), authz.RetiredNetworkLevel); !errors.Is(err, ErrNotKept) {
		t.Errorf("a read-back that differs: %v, want ErrNotKept", err)
	}

	kc, u = clearFixture(t)
	for i := range peoplePage {
		kc.add(person{sub: "filler-" + strconv.Itoa(i), name: "f", email: "f@x.invalid"})
	}
	if _, err := u.ClearNetworkGrant(t.Context(), authz.RetiredNetworkLevel); err == nil || len(kc.puts()) != 0 {
		t.Errorf("a full page: %v, PUTs %v", err, kc.puts())
	}
}

// TC-1292-15: the directory's designated object carries no network, even
// for a row an older release stored with one.
func TestDirectory_TC1292_15_NoNetwork(t *testing.T) {
	d, _ := openDesignations(t)
	if _, err := d.db.ExecContext(t.Context(), olderInsert, "designee", "", "admin", "gear-admin", "grant", 1); err != nil {
		t.Fatal(err)
	}
	u, _ := dirFixture()
	dir, err := NewDirectory(DirectoryDeps{Users: u, Designations: d})
	if err != nil {
		t.Fatal(err)
	}
	row := listByID(t, dir)["designee"]
	if row.Designated == nil || row.Designated.AppAccess != "admin" {
		t.Fatalf("designated %+v", row.Designated)
	}
	b, _ := json.Marshal(row.Designated)
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if _, has := m["network"]; has {
		t.Errorf("the designated object carries a network: %s", b)
	}
}
