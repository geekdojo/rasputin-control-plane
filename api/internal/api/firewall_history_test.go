package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	"github.com/geekdojo/rasputin-control-plane/api/internal/credmac/credmactest"
	"github.com/geekdojo/rasputin-control-plane/api/internal/firewall"
)

// Per-intent firewall change history through the routes
// (geekdojo/geekdojo-brain#324), over the real gate, the real firewall
// service and the real Recorder, acting as an administrator.

const pfBody = `{"kind":"port_forward","name":"web","spec":{"wanPort":8080,"lanPort":80,"lanHost":"10.0.0.5","protocol":"tcp"}}`

// createIntent POSTs body and returns the new intent's id.
func createIntent(t *testing.T, f *apiFixture, c *http.Cookie, body string) string {
	t.Helper()
	w := f.do(t, http.MethodPost, "/api/firewall/intents", body, c)
	if w.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	var in firewall.Intent
	if err := json.Unmarshal(w.Body.Bytes(), &in); err != nil || in.ID == "" {
		t.Fatalf("create body %s: %v", w.Body.String(), err)
	}
	return in.ID
}

// intentRows is the firewall-intent records on id, oldest first.
func (f *apiFixture) intentRows(t *testing.T, id string) []auditRow {
	t.Helper()
	return f.auditRows(t, "class = 'firewall-intent' AND target_id = ?", id)
}

// refsOf is the distinct refs of rows, in order of first appearance.
func refsOf(rows []auditRow) []string {
	var out []string
	for _, r := range rows {
		if !slices.Contains(out, r.Ref) {
			out = append(out, r.Ref)
		}
	}
	return out
}

// TC-324-17: a create, update and delete through the routes are one
// firewall-intent pair each, by the administrator, and no route pair.
func TestIntentHistory_TC324_17_OnePairPerChange(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	id := createIntent(t, f, c, pfBody)
	if w := f.do(t, http.MethodPatch, "/api/firewall/intents/"+id, `{"enabled":false}`, c); w.Code != http.StatusOK {
		t.Fatalf("patch: %d %s", w.Code, w.Body.String())
	}
	if w := f.do(t, http.MethodDelete, "/api/firewall/intents/"+id, "", c); w.Code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", w.Code, w.Body.String())
	}
	rows := f.intentRows(t, id)
	refs := refsOf(rows)
	if len(rows) != 6 || len(refs) != 3 {
		t.Fatalf("%d rows under %d refs, want 6 under 3: %+v", len(rows), len(refs), rows)
	}
	for i, op := range []string{"create", "update", "delete"} {
		rs := f.byRef(t, refs[i])
		if len(rs) != 2 {
			t.Errorf("%s: %d records under %s, want 2: %+v", op, len(rs), refs[i], rs)
			continue
		}
		for j, want := range []string{"started", "succeeded"} {
			r := rs[j]
			if r.Class != "firewall-intent" || r.Outcome != want || r.Action != "firewall.intent."+op ||
				r.Actor != "sub-alice" || r.TargetID != id || r.Budget != audit.BudgetActions {
				t.Errorf("%s record %d: %+v", op, j, r)
			}
		}
	}
	var via string
	db, err := sql.Open("sqlite", f.auditDB)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.QueryRow(`SELECT via FROM audit_records WHERE id = ?`, rows[0].ID).Scan(&via); err != nil || via != "rasputin-console" {
		t.Errorf("via %q %v, want rasputin-console", via, err)
	}
	if n := len(f.auditRows(t, "class = 'route'")); n != 0 {
		t.Errorf("%d route records, want none", n)
	}
}

// failAuditStore makes the fixture's audit store refuse every insert until
// the test ends.
func failAuditStore(t *testing.T, f *apiFixture) {
	t.Helper()
	db, err := sql.Open("sqlite", f.auditDB)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TRIGGER t324_down BEFORE INSERT ON audit_records
        BEGIN SELECT RAISE(ABORT, 'the test switched the store off'); END`); err != nil {
		t.Fatal(err)
	}
}

// TC-324-18: with the record down, each change is 503 audit_unavailable and
// is not made; the Recorder logs its ERROR under the answer's ref.
func TestIntentHistory_TC324_18_FailClosed(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	id := createIntent(t, f, c, pfBody)
	before, err := f.fw.ListIntents(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	failAuditStore(t, f)
	for _, req := range []struct{ method, path, body string }{
		{http.MethodPost, "/api/firewall/intents", pfBody},
		{http.MethodPatch, "/api/firewall/intents/" + id, `{"name":"renamed"}`},
		{http.MethodDelete, "/api/firewall/intents/" + id, ""},
	} {
		w := f.do(t, req.method, req.path, req.body, c)
		e := coded(t, w)
		if w.Code != http.StatusServiceUnavailable || e.Code != codeAuditUnavailable || e.Error != msgAuditWriteUnavailable || e.CorrelationID == "" {
			t.Errorf("%s: %d %+v", req.method, w.Code, e)
			continue
		}
		found := false
		for _, r := range f.auditLogs.withAttr("ref", e.CorrelationID) {
			found = found || (r.Level == slog.LevelError && r.Message == "audit: record not written")
		}
		if !found {
			t.Errorf("%s: no Recorder ERROR under %s", req.method, e.CorrelationID)
		}
	}
	after, err := f.fw.ListIntents(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != 1 || after[0].Name != before[0].Name || !after[0].UpdatedAt.Equal(before[0].UpdatedAt) {
		t.Errorf("intents %+v, want unchanged %+v", after, before)
	}
}

// TC-324-20: re-enabling a wan_config disables its sibling, and that PATCH's
// ref holds the update and the sibling's disable.
func TestIntentHistory_TC324_20_SiblingDisable(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	first := createIntent(t, f, c, `{"kind":"wan_config","name":"isp-a","enabled":true,"spec":{"proto":"dhcp"}}`)
	second := createIntent(t, f, c, `{"kind":"wan_config","name":"isp-b","enabled":true,"spec":{"proto":"dhcp"}}`)
	if w := f.do(t, http.MethodPatch, "/api/firewall/intents/"+first, `{"enabled":true}`, c); w.Code != http.StatusOK {
		t.Fatalf("patch: %d %s", w.Code, w.Body.String())
	}
	if got, _ := f.fw.GetIntent(f.ctx, second); got == nil || got.Enabled {
		t.Errorf("second %+v, want disabled", got)
	}
	var ref string
	for _, r := range f.intentRows(t, first) {
		if r.Action == "firewall.intent.update" {
			ref = r.Ref
		}
	}
	rs := f.byRef(t, ref)
	var actions []string
	for _, r := range rs {
		actions = append(actions, r.Action+"/"+r.TargetID+"/"+r.Outcome)
		if r.Action == "firewall.intent.disable" && r.Outcome == "started" {
			var d audit.FirewallIntentDetail
			if err := json.Unmarshal([]byte(r.Detail), &d); err != nil || !d.Before.Enabled || d.After.Enabled {
				t.Errorf("disable detail %s: %v", r.Detail, err)
			}
		}
	}
	want := []string{"firewall.intent.update/" + first + "/started", "firewall.intent.disable/" + second + "/started",
		"firewall.intent.update/" + first + "/succeeded", "firewall.intent.disable/" + second + "/succeeded"}
	if !slices.Equal(actions, want) {
		t.Errorf("records under the PATCH %v, want %v", actions, want)
	}
}

// failingIntentStore is the firewall store with its intent writes, or its
// lookup, failing with err.
type failingIntentStore struct {
	*firewall.Store
	writeErr, getErr error
}

func (s failingIntentStore) CreateIntent(ctx context.Context, i *firewall.Intent) error {
	if s.writeErr != nil {
		return s.writeErr
	}
	return s.Store.CreateIntent(ctx, i)
}

func (s failingIntentStore) UpdateIntent(ctx context.Context, i *firewall.Intent) error {
	if s.writeErr != nil {
		return s.writeErr
	}
	return s.Store.UpdateIntent(ctx, i)
}

func (s failingIntentStore) DeleteIntent(ctx context.Context, id string) error {
	if s.writeErr != nil {
		return s.writeErr
	}
	return s.Store.DeleteIntent(ctx, id)
}

func (s failingIntentStore) GetIntent(ctx context.Context, id string) (*firewall.Intent, error) {
	if s.getErr != nil {
		return nil, s.getErr
	}
	return s.Store.GetIntent(ctx, id)
}

// useFirewallStore rebuilds the server's firewall service over st.
func useFirewallStore(t *testing.T, f *apiFixture, st failingIntentStore) {
	t.Helper()
	svc, err := firewall.NewService(st, credmactest.Key(t), f.audit)
	if err != nil {
		t.Fatal(err)
	}
	f.srv.fwState, f.srv.fwIntents = svc, svc
}

// TC-324-21: store failures are a coded 500 whose body holds none of the
// cause, which is in the refusal log line; a missing id is a coded 404 with
// no record.
func TestIntentHistory_TC324_21_CodedFailures(t *testing.T) {
	const sqlText = "UNIQUE constraint failed: firewall_intents.id"
	f := newAPIFixture(t)
	c := f.authenticate(t)
	id := createIntent(t, f, c, pfBody)
	want500 := func(what string, w *httptest.ResponseRecorder) {
		t.Helper()
		body, code := w.Body.String(), w.Code
		var e codedError
		if err := json.Unmarshal([]byte(body), &e); err != nil {
			t.Fatalf("%s: %s", what, body)
		}
		if code != http.StatusInternalServerError || e.Code != codeFirewallIntentUnavailable ||
			e.Error != msgFirewallIntentUnavailable || e.CorrelationID == "" {
			t.Errorf("%s: %d %+v", what, code, e)
		}
		if strings.Contains(body, "UNIQUE") || strings.Contains(body, "SENTINEL") || strings.Contains(body, "closed") {
			t.Errorf("%s: the body carries the cause: %s", what, body)
		}
		logged := false
		for _, r := range f.logs.withAttr("correlation_id", e.CorrelationID) {
			r.Attrs(func(a slog.Attr) bool {
				if a.Key == "err" && r.Level == slog.LevelWarn && r.Message == "api: request refused" &&
					(strings.Contains(a.Value.String(), "UNIQUE") || strings.Contains(a.Value.String(), "SENTINEL") ||
						strings.Contains(a.Value.String(), "closed")) {
					logged = true
				}
				return true
			})
		}
		if !logged {
			t.Errorf("%s: the cause is not in the WARN refusal under %s", what, e.CorrelationID)
		}
	}

	useFirewallStore(t, f, failingIntentStore{Store: f.fw, writeErr: errors.New(sqlText)})
	for _, req := range []struct{ method, path, body string }{
		{http.MethodPost, "/api/firewall/intents", pfBody},
		{http.MethodPatch, "/api/firewall/intents/" + id, `{"name":"x"}`},
		{http.MethodDelete, "/api/firewall/intents/" + id, ""},
	} {
		w := f.do(t, req.method, req.path, req.body, c)
		want500(req.method, w)
	}

	// The service's own lookup fails.
	useFirewallStore(t, f, failingIntentStore{Store: f.fw, getErr: errors.New("SENTINEL get: " + sqlText)})
	w := f.do(t, http.MethodPatch, "/api/firewall/intents/"+id, `{"name":"x"}`, c)
	want500("PATCH, service lookup", w)

	// The handler's own lookup fails.
	closed, err := firewall.OpenStore(f.ctx, filepath.Join(t.TempDir(), "closed.db"))
	if err != nil {
		t.Fatal(err)
	}
	_ = closed.Close()
	f.srv.fw = closed
	w = f.do(t, http.MethodPatch, "/api/firewall/intents/"+id, `{"name":"x"}`, c)
	want500("PATCH, handler lookup", w)

	g := newAPIFixture(t)
	gc := g.authenticate(t)
	for _, method := range []string{http.MethodPatch, http.MethodDelete} {
		w := g.do(t, method, "/api/firewall/intents/ghost", `{}`, gc)
		e := coded(t, w)
		if w.Code != http.StatusNotFound || e.Code != codeFirewallIntentNotFound || e.Error != msgFirewallIntentNotFound || e.CorrelationID == "" {
			t.Errorf("%s ghost: %d %+v", method, w.Code, e)
		}
	}
	if n := len(g.auditRows(t, "class = 'firewall-intent'")); n != 0 {
		t.Errorf("%d firewall-intent records for missing ids, want 0", n)
	}
}

// TC-324-22: one intent's history is read on its own through both routes,
// paged, under AR §6's narrowing.
func TestIntentHistory_TC324_22_ReadOneIntent(t *testing.T) {
	f := newAPIFixture(t)
	f.srv.SetAccountsDirectory(fakeDirectory{rows: []accounts.PersonRow{{ID: "sub-alice", Username: "alice"}}}, fakeGroups{})
	c := f.authenticate(t)
	p := createIntent(t, f, c, pfBody)
	f.do(t, http.MethodPatch, "/api/firewall/intents/"+p, `{"enabled":false}`, c)
	f.do(t, http.MethodDelete, "/api/firewall/intents/"+p, "", c)
	q := createIntent(t, f, c, pfBody)
	f.do(t, http.MethodPatch, "/api/firewall/intents/"+q, `{"name":"q2"}`, c)
	// An unrelated route record on the same id, as the gate writes one.
	if err := f.audit.Record(f.ctx, audit.Record{ID: "route-on-p", Class: audit.ClassRoute, Outcome: audit.OutcomeSucceeded,
		Actor: "sub-alice", TargetKind: "id", TargetID: p, Action: "PATCH /api/x/{id}", Capability: "nodes"}); err != nil {
		t.Fatal(err)
	}
	var want []string
	rows := f.intentRows(t, p)
	for i := len(rows) - 1; i >= 0; i-- {
		want = append(want, rows[i].ID)
	}
	if len(want) != 6 {
		t.Fatalf("%d records for P, want 6", len(want))
	}
	filter := "targetKind=firewall-intent&targetId=" + p
	pageIDs := func(pg auditPage) []string {
		var out []string
		for _, e := range pg.Records {
			out = append(out, e.ID)
		}
		return out
	}

	full := readPage(t, f.do(t, http.MethodGet, "/api/audit-records?"+filter, "", c))
	if got := pageIDs(full); !slices.Equal(got, want) {
		t.Errorf("iam read %v, want %v", got, want)
	}
	for _, e := range full.Records {
		if e.TargetKind != "firewall-intent" || e.TargetID != p || e.Actor != "sub-alice" || e.ActorName != "alice" || e.At.IsZero() {
			t.Errorf("entry %+v", e)
		}
		if e.Outcome == "started" {
			var d audit.FirewallIntentDetail
			if err := json.Unmarshal(e.Detail, &d); err != nil || len(d.Changed) == 0 || (d.Before == nil && d.After == nil) {
				t.Errorf("%s detail %s: %v", e.ID, e.Detail, err)
			}
		}
	}

	var paged []string
	next := int64(0)
	for range 4 {
		path := "/api/audit-records?" + filter + "&limit=2"
		if next != 0 {
			path += fmt.Sprintf("&before=%d", next)
		}
		pg := readPage(t, f.do(t, http.MethodGet, path, "", c))
		paged = append(paged, pageIDs(pg)...)
		if next = pg.Next; next == 0 {
			break
		}
	}
	// Three full pages of two; the third's next leads to an empty last page.
	if !slices.Equal(paged, want) || next != 0 {
		t.Errorf("paged %v (next %d), want %v", paged, next, want)
	}

	if got := pageIDs(readPage(t, f.do(t, http.MethodGet, "/api/me/audit-records?"+filter, "", c))); !slices.Equal(got, want) {
		t.Errorf("own read %v, want %v", got, want)
	}
	viewer := f.authenticateAs(t, "sub-vic", "vic", "viewer")
	if got := readPage(t, f.do(t, http.MethodGet, "/api/me/audit-records?"+filter, "", viewer)); len(got.Records) != 0 {
		t.Errorf("a stranger's own read %v, want empty", pageIDs(got))
	}
	if w := f.do(t, http.MethodGet, "/api/audit-records?"+filter, "", viewer); w.Code != http.StatusForbidden {
		t.Errorf("viewer's iam read: %d", w.Code)
	}
}

// TC-324-23: a database from the previous release gains the target index on
// open; an existing wan_config's update records its stored row without the
// secret; earlier route records still read, and the filtered read has the
// new pair.
func TestIntentHistory_TC324_23_Upgrade(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	const secret = "Pw-324-upgrade"
	now := time.Now().UTC()
	wan := &firewall.Intent{ID: "wan-old", Kind: "wan_config", Name: "isp", Enabled: true,
		Spec: json.RawMessage(`{"proto":"pppoe","username":"u@isp","secret":"` + secret + `"}`), CreatedAt: now, UpdatedAt: now}
	if err := f.fw.CreateIntent(f.ctx, wan); err != nil {
		t.Fatal(err)
	}
	if err := f.audit.Record(f.ctx, audit.Record{ID: "req:old:started", Class: audit.ClassRoute, Outcome: audit.OutcomeStarted,
		Actor: "sub-alice", TargetKind: "id", TargetID: "wan-old", Action: "PATCH /api/firewall/intents/{id}", Ref: "old",
		Capability: "firewall"}); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", f.auditDB)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`DROP INDEX idx_audit_records_target`); err != nil {
		t.Fatal(err)
	}
	logs := &logCapture{}
	st, err := audit.OpenStore(f.ctx, f.auditDB, time.Now, slog.New(logs))
	if err != nil {
		t.Fatalf("open the previous release's database: %v", err)
	}
	_ = st.Close()
	for _, r := range logs.recs {
		if r.Level >= slog.LevelError {
			t.Errorf("open logged %s", r.Message)
		}
	}
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE name = 'idx_audit_records_target'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("target index %d %v, want 1", n, err)
	}

	if w := f.do(t, http.MethodPatch, "/api/firewall/intents/wan-old", `{"name":"isp-renamed"}`, c); w.Code != http.StatusOK {
		t.Fatalf("patch: %d %s", w.Code, w.Body.String())
	}
	rows := f.intentRows(t, "wan-old")
	if len(rows) != 2 {
		t.Fatalf("%d records, want the update pair", len(rows))
	}
	var d audit.FirewallIntentDetail
	if err := json.Unmarshal([]byte(rows[0].Detail), &d); err != nil {
		t.Fatal(err)
	}
	if d.Before == nil || d.Before.Name != "isp" || strings.Contains(string(d.Before.Spec), "secret") || !slices.Equal(d.Changed, []string{"name"}) {
		t.Errorf("update detail %s", rows[0].Detail)
	}
	if strings.Contains(rows[0].Detail, secret) {
		t.Error("the detail carries the secret")
	}
	found := false
	for _, e := range readPage(t, f.do(t, http.MethodGet, "/api/audit-records", "", c)).Records {
		found = found || e.ID == "req:old:started"
	}
	if !found {
		t.Error("the earlier route record is not read")
	}
	pg := readPage(t, f.do(t, http.MethodGet, "/api/audit-records?targetKind=firewall-intent&targetId=wan-old", "", c))
	if len(pg.Records) != 2 || pg.Records[0].ID != rows[1].ID || pg.Records[1].ID != rows[0].ID {
		t.Errorf("filtered read %+v, want the update pair", pg.Records)
	}
}

// TC-324-24: the read routes' target parameters (SEC-INPUT).
func TestAuditRead_TC324_24_TargetQuery(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	kind32, id96 := strings.Repeat("k", 32), strings.Repeat("i", 96)
	for _, route := range []string{"/api/audit-records", "/api/me/audit-records"} {
		for _, q := range []string{"targetKind=firewall-intent&targetId=X", "targetKind=firewall-intent&targetId=X&limit=5&before=9",
			"targetKind=" + kind32 + "&targetId=" + id96} {
			if w := f.do(t, http.MethodGet, route+"?"+q, "", c); w.Code != http.StatusOK {
				t.Errorf("%s?%s: %d %s", route, q, w.Code, w.Body.String())
			}
		}
		for _, q := range []string{"targetKind=firewall-intent", "targetId=X", "targetKind=&targetId=X", "targetKind=firewall-intent&targetId=",
			"targetKind=" + kind32 + "k&targetId=X", "targetKind=firewall-intent&targetId=" + id96 + "i",
			"targetKind=firewall-intent&targetId=X&targetId=Y", "targetKind=firewall-intent&targetId=X&actor=A",
			"account=sub-zed", "x=1", "limit=0", "limit=201", "limit=abc", "before=-1", "before=0", "before=abc", "limit=5&limit=6"} {
			w := f.do(t, http.MethodGet, route+"?"+q, "", c)
			if e := coded(t, w); w.Code != http.StatusBadRequest || e.Code != codeAuditQueryInvalid ||
				e.Error != "The history can be asked for only with a limit from 1 to 200, a positive before, a targetKind together with its targetId, and view=sessions." {
				t.Errorf("%s?%s: %d %+v", route, q, w.Code, e)
			}
		}
	}
}
