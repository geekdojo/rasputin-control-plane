package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sort"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/breakglass"
	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
)

// The route gate's and the read routes' share of the audit record
// (geekdojo/geekdojo-brain#322), through the real gate, the real Recorder and
// a real audit_records table.

type auditRow struct {
	ID, Class, Outcome, Actor, Subject, TargetKind, TargetID, Action, Ref, Source, Budget, Detail string
}

// auditRows is the audit records matching where, oldest first.
func (f *apiFixture) auditRows(t *testing.T, where string, args ...any) []auditRow {
	t.Helper()
	db, err := sql.Open("sqlite", f.auditDB)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rs, err := db.Query(`SELECT id, class, outcome, actor, subject, target_kind, target_id, action, ref, source, budget, detail
        FROM audit_records WHERE `+where+` ORDER BY seq`, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	var out []auditRow
	for rs.Next() {
		var r auditRow
		if err := rs.Scan(&r.ID, &r.Class, &r.Outcome, &r.Actor, &r.Subject, &r.TargetKind, &r.TargetID, &r.Action, &r.Ref,
			&r.Source, &r.Budget, &r.Detail); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

// byRef is the records under one correlation id.
func (f *apiFixture) byRef(t *testing.T, ref string) []auditRow {
	t.Helper()
	return f.auditRows(t, "ref = ?", ref)
}

// serve sends one request through m.
func serve322(m http.Handler, method, path string, c *http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	if c != nil {
		req.AddCookie(c)
	}
	w := httptest.NewRecorder()
	m.ServeHTTP(w, req)
	return w
}

// TC-322-26: a person's System kind is still 403 job_system_only, and one
// refused record is in personal under the answer's correlation id.
func TestAuditGate_TC322_26_SystemKindRefused(t *testing.T) {
	f := newAPIFixture(t)
	w := f.do(t, http.MethodPost, "/api/jobs", `{"kind":"identity.move"}`, f.authenticate(t))
	wantRefused(t, "identity.move", w, "job_system_only")
	rs := f.byRef(t, coded(t, w).CorrelationID)
	if len(rs) != 1 || rs[0].Outcome != "refused" || rs[0].Budget != audit.BudgetPersonal || rs[0].Action != "identity.move" {
		t.Errorf("records %+v, want one refused in personal", rs)
	}
}

// TC-322-28: the route markers, pinned.
func TestAuditGate_TC322_28_RouteMarkers(t *testing.T) {
	f := routeFixture(t)
	m := f.srv.routes()
	got := map[routeMarker][]string{}
	for _, p := range m.Patterns() {
		if r, ok := m.Rule(p); ok && r.marker != markerNone {
			got[r.marker] = append(got[r.marker], p)
		}
	}
	want := map[routeMarker][]string{
		markerRecordedRead: {"GET /api/mesh/keys", "GET /ws/bmc/{nodeId}/sol"},
		markerSelfRecorded: {"DELETE /api/me/credentials/{id}", "PATCH /api/me", "PATCH /api/me/credentials/{id}",
			"POST /api/accounts/{id}/reset-password", "POST /api/me/sessions/end-others", "POST /api/repair/end",
			"PUT /api/me/require-mfa",
			// geekdojo/geekdojo-brain#1047: a certificate's revocation is
			// recorded by the Job it submits (TestRevokeOwn_TC322_28_RecordedByItsJob).
			"DELETE /api/me/network/certificates/{id}",
			// TC-324-19: the intent routes are recorded by the firewall service.
			"POST /api/firewall/intents", "PATCH /api/firewall/intents/{id}", "DELETE /api/firewall/intents/{id}",
			// TC-1044-24: the network credential requests are recorded by the
			// Job their fresh sign-in submits; the download is not here: the
			// gate records it.
			"POST /api/me/network/password", "POST /api/me/network/certificates",
			// geekdojo/geekdojo-brain#1036: a device's removal is recorded by
			// the Job it submits.
			"DELETE /api/me/devices/{id}", "DELETE /api/accounts/{id}/devices/{deviceId}"},
	}
	for mk, ps := range want {
		sort.Strings(got[mk])
		sort.Strings(ps)
		if strings.Join(got[mk], "|") != strings.Join(ps, "|") {
			t.Errorf("marker %d: %v, want %v", mk, got[mk], ps)
		}
	}
	if len(got) != len(want) {
		t.Errorf("markers %v", got)
	}
	for _, p := range []string{"PUT /api/console/root-password", "POST /api/bmc/config", "POST /api/me/sign-in-methods"} {
		if r, ok := m.Rule(p); !ok || r.marker != markerNone {
			t.Errorf("%s: marker %d (%v), want none", p, r.marker, ok)
		}
	}
	for p, want := range map[string]string{"GET /api/audit-records": "control:iam", "GET /api/me/audit-records": "self"} {
		if r, ok := m.Rule(p); !ok || r.label() != want {
			t.Errorf("%s: %q, want %s", p, r.label(), want)
		}
	}
}

// direct is a handler under rule at pattern, served without a session
// middleware, with ctx's values on every request.
func direct(f *apiFixture, pattern string, rule routeRule, ctx func(context.Context) context.Context) http.Handler {
	m := http.NewServeMux()
	h := f.srv.authorize(rule, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	m.Handle(pattern, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(w, r.WithContext(ctx(r.Context())))
	}))
	return m
}

// TC-322-29: a refusal on a need, job, anyJob and repair rule is one refused
// record in personal under the 403's correlation id; with the record down
// the 403 is unchanged.
func TestAuditGate_TC322_29_Refusals(t *testing.T) {
	f := newAPIFixture(t)
	viewer := f.authenticateAs(t, "sub-vic", "vic", "viewer")
	none := func(ctx context.Context) context.Context { return ctx }
	repair := func(ctx context.Context) context.Context { return breakglass.WithSession(ctx, breakglass.Session{}) }
	for _, c := range []struct {
		name, actor string
		w           *httptest.ResponseRecorder
	}{
		{"need", "sub-vic", f.do(t, http.MethodPost, "/api/firewall/intents", `{}`, viewer)},
		{"job", "sub-vic", f.do(t, http.MethodPost, "/api/bmc/n1/power/cycle", "", viewer)},
		{"anyJob", "", serve322(direct(f, "POST /api/jobs", anyJob(), none), http.MethodPost, "/api/jobs", nil)},
		{"repair", audit.ActorBreakGlass, serve322(direct(f, "POST /api/repair/t322",
			routeRule{kind: ruleNeed, need: authz.NeedControl(authz.Nodes), repair: true}, repair), http.MethodPost, "/api/repair/t322", nil)},
	} {
		if c.w.Code != http.StatusForbidden {
			t.Errorf("%s: %d %s", c.name, c.w.Code, c.w.Body.String())
			continue
		}
		rs := f.byRef(t, coded(t, c.w).CorrelationID)
		if len(rs) != 1 || rs[0].Outcome != "refused" || rs[0].Budget != audit.BudgetPersonal || rs[0].Actor != c.actor {
			t.Errorf("%s: records %+v, want one refused in personal by %q", c.name, rs, c.actor)
		}
	}

	up := coded(t, f.do(t, http.MethodPost, "/api/firewall/intents", `{}`, viewer))
	f.auditFail.on.Store(true)
	w := f.do(t, http.MethodPost, "/api/firewall/intents", `{}`, viewer)
	down := coded(t, w)
	if w.Code != http.StatusForbidden || down.Code != up.Code || down.Error != up.Error || down.CorrelationID == "" {
		t.Errorf("with the record down: %d %+v, want %+v", w.Code, down, up)
	}
}

// t322Routes is a gated control route, a self route and a recorded socket
// over test handlers, as gate registers them.
type t322Routes struct {
	m       *routeMux
	status  atomic.Int32
	ran     atomic.Int32
	sawLead atomic.Bool
}

func newT322Routes(t *testing.T, f *apiFixture) *t322Routes {
	t.Helper()
	g := &t322Routes{m: newRouteMux()}
	g.status.Store(http.StatusNoContent)
	lead := func(r *http.Request, suffix string) {
		if req, ok := audit.RequestFrom(r.Context()); ok && len(f.auditRows(t, "id = ?", "req:"+req.Ref+":"+suffix)) == 1 {
			g.sawLead.Store(true)
		}
	}
	f.srv.gate(g.m, "POST /api/t322/{id}", needs(authz.NeedControl(authz.Nodes)), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.ran.Add(1)
		lead(r, "started")
		if s := int(g.status.Load()); s == http.StatusConflict {
			f.srv.writeCodedError(w, r, s, "t322_conflict", "It conflicts.")
		} else {
			w.WriteHeader(s)
		}
	}))
	f.srv.gate(g.m, "PUT /api/me/t322/{id}", needs(authz.NeedSelf()), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.ran.Add(1)
		lead(r, "started")
		w.WriteHeader(http.StatusOK)
	}))
	f.srv.gate(g.m, "GET /ws/t322/{nodeId}", needs(authz.NeedControl(authz.BMC)).recordedRead(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.ran.Add(1) // the socket would be accepted here
		lead(r, "opened")
	}))
	return g
}

// TC-322-30: writes are recorded around the handler: started first, the
// outcome by status, the pattern as the action and the first wildcard as
// the target, cut to 96 bytes; control in actions, self in personal under
// the person.
func TestAuditGate_TC322_30_Writes(t *testing.T) {
	f := newAPIFixture(t)
	g := newT322Routes(t, f)
	admin := f.authenticate(t)
	long := strings.Repeat("n", 200)
	check := func(name string, w *httptest.ResponseRecorder, wantStatus int, action, outcome, budget, subject string) {
		t.Helper()
		if w.Code != wantStatus || !g.sawLead.Load() {
			t.Fatalf("%s: %d, handler saw started %v", name, w.Code, g.sawLead.Load())
		}
		g.sawLead.Store(false)
		rs := f.auditRows(t, "action = ?", action)
		if len(rs) < 2 {
			t.Fatalf("%s: %+v", name, rs)
		}
		st, out := rs[len(rs)-2], rs[len(rs)-1]
		if st.Outcome != "started" || out.Outcome != outcome || out.Ref != st.Ref || st.Budget != budget || out.Budget != budget ||
			st.Actor != "sub-alice" || st.Subject != subject || st.TargetKind != "id" || len(st.TargetID) != 96 {
			t.Errorf("%s: started %+v, outcome %+v", name, st, out)
		}
		if out.Detail != fmt.Sprintf(`{"status":%d}`, wantStatus) {
			t.Errorf("%s: detail %s", name, out.Detail)
		}
	}
	check("control 204", serve322(g.m, http.MethodPost, "/api/t322/"+long, admin), 204, "POST /api/t322/{id}", "succeeded", audit.BudgetActions, "")
	g.status.Store(http.StatusConflict)
	check("control 409", serve322(g.m, http.MethodPost, "/api/t322/"+long, admin), 409, "POST /api/t322/{id}", "failed", audit.BudgetActions, "")
	check("self 200", serve322(g.m, http.MethodPut, "/api/me/t322/"+long, admin), 200, "PUT /api/me/t322/{id}", "succeeded", audit.BudgetPersonal, "sub-alice")
}

// TC-322-31: a started that cannot be written answers 503
// audit_unavailable, the handler never runs, and one ERROR names the
// correlation id, the action and the error.
func TestAuditGate_TC322_31_FailsClosed(t *testing.T) {
	f := newAPIFixture(t)
	g := newT322Routes(t, f)
	f.auditFail.on.Store(true)
	w := serve322(g.m, http.MethodPost, "/api/t322/n1", f.authenticate(t))
	e := coded(t, w)
	if w.Code != http.StatusServiceUnavailable || e.Code != "audit_unavailable" ||
		e.Error != "Rasputin couldn't record this change, so it wasn't made. Try again." || e.CorrelationID == "" {
		t.Errorf("%d %+v", w.Code, e)
	}
	if g.ran.Load() != 0 {
		t.Error("the handler ran")
	}
	logs := f.records(slog.LevelError, "api: action refused: the audit record is unavailable")
	if len(logs) != 1 {
		t.Fatalf("%d ERROR records", len(logs))
	}
	a := attrs(logs[0])
	if a["correlation_id"] != e.CorrelationID || a["action"] != "POST /api/t322/{id}" || a["err"] == "" {
		t.Errorf("log attrs %v", a)
	}
}

// TC-322-32: GET reads write nothing, a recorded read writes started and an
// outcome, and a self-recorded route writes only its refusals.
func TestAuditGate_TC322_32_ReadsAndSelfRecorded(t *testing.T) {
	f := newAPIFixture(t)
	admin := f.authenticate(t)
	f.do(t, http.MethodGet, "/api/nodes", "", admin)
	f.do(t, http.MethodGet, "/api/accounts", "", admin)
	for _, a := range []string{"GET /api/nodes", "GET /api/accounts"} {
		if rs := f.auditRows(t, "action = ?", a); len(rs) != 0 {
			t.Errorf("%s wrote %+v", a, rs)
		}
	}
	f.do(t, http.MethodGet, "/api/mesh/keys", "", admin)
	if rs := f.auditRows(t, "action = 'GET /api/mesh/keys'"); len(rs) != 2 || rs[0].Outcome != "started" || rs[1].Outcome == "" {
		t.Errorf("mesh keys: %+v", rs)
	}
	f.do(t, http.MethodPost, "/api/accounts/acct-b/reset-password", `{}`, admin)
	f.do(t, http.MethodPatch, "/api/me", `{"name":"x"}`, admin)
	viewer := f.authenticateAs(t, "sub-vic", "vic", "viewer")
	f.do(t, http.MethodPost, "/api/accounts/acct-b/reset-password", `{}`, viewer)
	rs := f.auditRows(t, "class = 'route' AND action IN ('POST /api/accounts/{id}/reset-password', 'PATCH /api/me')")
	if len(rs) != 1 || rs[0].Outcome != "refused" || rs[0].Actor != "sub-vic" {
		t.Errorf("self-recorded routes wrote %+v, want the viewer's refusal only", rs)
	}
}

// TC-322-33: the socket's opened is written before it is accepted, then
// closed; an opened that fails is 503 and no socket.
func TestAuditGate_TC322_33_Socket(t *testing.T) {
	f := newAPIFixture(t)
	g := newT322Routes(t, f)
	admin := f.authenticate(t)
	serve322(g.m, http.MethodGet, "/ws/t322/c01", admin)
	if !g.sawLead.Load() {
		t.Error("the socket was reached before opened was written")
	}
	rs := f.auditRows(t, "action = 'GET /ws/t322/{nodeId}'")
	if len(rs) != 2 || rs[0].Outcome != "opened" || rs[1].Outcome != "closed" || rs[0].TargetID != "c01" {
		t.Errorf("records %+v", rs)
	}
	f.auditFail.on.Store(true)
	w := serve322(g.m, http.MethodGet, "/ws/t322/c01", admin)
	if w.Code != http.StatusServiceUnavailable || coded(t, w).Code != "audit_unavailable" || g.ran.Load() != 1 {
		t.Errorf("opened down: %d, socket reached %d times", w.Code, g.ran.Load())
	}
}

// TC-322-34: a recorded route's coded error and a gate refusal carry the
// correlation id their records are under.
func TestAuditGate_TC322_34_OneCorrelationID(t *testing.T) {
	f := newAPIFixture(t)
	g := newT322Routes(t, f)
	g.status.Store(http.StatusConflict)
	w := serve322(g.m, http.MethodPost, "/api/t322/n1", f.authenticate(t))
	if rs := f.byRef(t, coded(t, w).CorrelationID); len(rs) != 2 {
		t.Errorf("handler's coded error: records %+v", rs)
	}
	w = serve322(g.m, http.MethodPost, "/api/t322/n1", f.authenticateAs(t, "sub-vic", "vic", "viewer"))
	if rs := f.byRef(t, coded(t, w).CorrelationID); len(rs) != 1 || rs[0].Outcome != "refused" {
		t.Errorf("gate refusal: records %+v", rs)
	}
}

// TC-322-35: ErrUnavailable from the runner answers 503 audit_unavailable
// on a job route and through writeAccountAnswer. The account routes'
// submissions are made after the sign-in step, through writeAccountAnswer,
// so its mapping is called directly.
func TestAuditGate_TC322_35_RunnerUnavailable(t *testing.T) {
	f := newAPIFixture(t)
	f.runner.Register(noop("diag.ping"))
	f.auditFail.on.Store(true)
	w := f.do(t, http.MethodPost, "/api/jobs", `{"kind":"diag.ping","spec":{"nodeId":"n1"}}`, f.authenticate(t))
	if e := coded(t, w); w.Code != http.StatusServiceUnavailable || e.Code != "audit_unavailable" {
		t.Errorf("job route: %d %+v", w.Code, e)
	}
	if got := f.rows(t, "diag.ping"); len(got) != 0 {
		t.Errorf("%d rows", len(got))
	}
	w = httptest.NewRecorder()
	f.srv.writeAccountAnswer(w, httptest.NewRequest(http.MethodDelete, "/api/me/credentials/a1", nil), "accounts.remove_credential", "",
		accounts.Answer{}, fmt.Errorf("jobs: record the start: %w: down", audit.ErrUnavailable))
	if e := coded(t, w); w.Code != http.StatusServiceUnavailable || e.Code != "audit_unavailable" {
		t.Errorf("writeAccountAnswer: %d %+v", w.Code, e)
	}
}

// seed writes one record by actor about subject.
func seed(t *testing.T, f *apiFixture, id, actor, subject string, src netip.Addr) {
	t.Helper()
	if err := f.audit.Record(context.Background(), audit.Record{ID: id, Class: audit.ClassRoute, Outcome: audit.OutcomeSucceeded,
		Actor: actor, Subject: subject, Action: "t322", Source: src, Capability: string(authz.Nodes)}); err != nil {
		t.Fatal(err)
	}
}

func readPage(t *testing.T, w *httptest.ResponseRecorder) auditPage {
	t.Helper()
	var p auditPage
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &p) != nil {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	return p
}

// TC-322-36: the read routes' gate, narrowing and input.
func TestAuditRead_TC322_36_RoutesAndInput(t *testing.T) {
	f := newAPIFixture(t)
	operator := f.authenticateAs(t, "sub-otto", "otto", "operator")
	w := f.do(t, http.MethodGet, "/api/audit-records", "", operator)
	if w.Code != http.StatusForbidden {
		t.Fatalf("operator: %d", w.Code)
	}
	if rs := f.byRef(t, coded(t, w).CorrelationID); len(rs) != 1 || rs[0].Action != "GET /api/audit-records" {
		t.Errorf("operator's refusal: %+v", rs)
	}

	people := map[string]*http.Cookie{
		"sub-rae":   f.authenticateAs(t, "sub-rae", "rae"),
		"sub-vic":   f.authenticateAs(t, "sub-vic", "vic", "viewer"),
		"sub-alice": f.authenticate(t),
	}
	for sub := range people {
		seed(t, f, "own:"+sub, sub, "", netip.Addr{})
		seed(t, f, "about:"+sub, "sub-zed", sub, netip.Addr{})
	}
	seed(t, f, "zed", "sub-zed", "", netip.Addr{})
	for sub, c := range people {
		p := readPage(t, f.do(t, http.MethodGet, "/api/me/audit-records", "", c))
		var ids []string
		for _, e := range p.Records {
			if e.Actor != sub && e.Subject != sub {
				t.Errorf("%s read %+v", sub, e.Entry)
			}
			ids = append(ids, e.ID)
		}
		if !strings.Contains(strings.Join(ids, ","), "own:"+sub) || !strings.Contains(strings.Join(ids, ","), "about:"+sub) {
			t.Errorf("%s read %v, want its own two", sub, ids)
		}
	}
	for _, q := range []string{"account=sub-zed", "x=1", "limit=0", "limit=201", "limit=abc", "before=-1", "before=0", "before=abc", "limit=5&limit=6"} {
		w := f.do(t, http.MethodGet, "/api/me/audit-records?"+q, "", people["sub-alice"])
		if e := coded(t, w); w.Code != http.StatusBadRequest || e.Code != "audit_query_invalid" {
			t.Errorf("?%s: %d %+v", q, w.Code, e)
		}
	}
	for i := range 60 {
		seed(t, f, fmt.Sprintf("bulk:%d", i), "sub-alice", "", netip.Addr{})
	}
	if p := readPage(t, f.do(t, http.MethodGet, "/api/me/audit-records", "", people["sub-alice"])); len(p.Records) != 50 || p.Next == 0 {
		t.Errorf("default page: %d records, next %d", len(p.Records), p.Next)
	}
}

// F-322-23: GET /api/audit-records answers a record's detail as it was
// stored.
func TestAuditRead_Detail(t *testing.T) {
	f := newAPIFixture(t)
	admin := f.authenticate(t)
	if err := f.audit.Record(context.Background(), audit.Record{ID: "rs", Class: audit.ClassRestored,
		Outcome: audit.OutcomeSucceeded, Actor: audit.ActorSystem,
		Detail: audit.RestoredDetail{Generation: "gen-7", GenerationCreatedAt: 5, RestoreID: "rs-1"}}); err != nil {
		t.Fatal(err)
	}
	for _, e := range readPage(t, f.do(t, http.MethodGet, "/api/audit-records", "", admin)).Records {
		if e.ID != "rs" {
			continue
		}
		if want := `{"generation":"gen-7","generationCreatedAt":5,"restoreId":"rs-1"}`; string(e.Detail) != want {
			t.Errorf("detail %s, want %s", e.Detail, want)
		}
		return
	}
	t.Error("the restored record is not in the read")
}

// probeMyAuditRecordsIDOR (TC-322-36): Alice reads only her own records and
// the ones about her, with no other person's source, and naming Bob is
// refused.
func probeMyAuditRecordsIDOR(t *testing.T) {
	f := newAPIFixture(t)
	alice := f.authenticate(t)
	bobSrc := netip.MustParseAddr("192.0.2.5")
	seed(t, f, "a1", "sub-alice", "", netip.MustParseAddr("192.0.2.4"))
	seed(t, f, "b-about-a", "sub-bob", "sub-alice", bobSrc)
	seed(t, f, "b1", "sub-bob", "", bobSrc)
	for _, path := range []string{"/api/me/audit-records?account=sub-bob", "/api/me/audit-records?actor=sub-bob"} {
		if w := f.do(t, http.MethodGet, path, "", alice); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
	w := f.do(t, http.MethodGet, "/api/me/audit-records", "", alice)
	p := readPage(t, w)
	got := map[string]audit.Entry{}
	for _, e := range p.Records {
		got[e.ID] = e.Entry
	}
	if _, ok := got["b1"]; ok || len(got) != 2 {
		t.Errorf("Alice read %v", got)
	}
	if e := got["b-about-a"]; e.Source != "" || e.SourceClass != "" {
		t.Errorf("Bob's source reached Alice: %+v", e)
	}
	if strings.Contains(w.Body.String(), bobSrc.String()) {
		t.Error("Bob's address is in Alice's answer")
	}
	if w := f.do(t, http.MethodGet, "/api/me/audit-records", "", nil); w.Code != http.StatusUnauthorized {
		t.Errorf("no session: %d", w.Code)
	}
}

// failingReader is an AuditReader whose store is down.
type failingReader struct{}

func (failingReader) List(context.Context, audit.Reader, audit.Query) (audit.Page, error) {
	return audit.Page{}, fmt.Errorf("%w: test", audit.ErrUnavailable)
}

// TC-322-37: names on read.
func TestAuditRead_TC322_37_Names(t *testing.T) {
	f := newAPIFixture(t)
	admin := f.authenticate(t)
	f.srv.SetAccountsDirectory(fakeDirectory{rows: []accounts.PersonRow{
		{ID: "sub-alice", Username: "alice", DisplayName: "Alice A"}, {ID: "acct-b", Username: "bee"}}}, fakeGroups{})
	seed(t, f, "r1", "sub-alice", "acct-b", netip.Addr{})
	seed(t, f, "r2", "acct-gone", "acct-gone2", netip.Addr{})
	seed(t, f, "r3", audit.ActorSystem, "", netip.Addr{})
	seed(t, f, "r4", audit.ActorBreakGlass, "", netip.Addr{})
	seed(t, f, "r5", "", "", netip.Addr{})
	got := map[string]auditEntry{}
	for _, e := range readPage(t, f.do(t, http.MethodGet, "/api/audit-records", "", admin)).Records {
		got[e.ID] = e
	}
	if e := got["r1"]; e.ActorName != "Alice A" || e.SubjectName != "bee" || e.ActorRemoved || e.SubjectRemoved {
		t.Errorf("r1 %+v", e)
	}
	if e := got["r2"]; !e.ActorRemoved || !e.SubjectRemoved || e.ActorName != "" {
		t.Errorf("r2 %+v", e)
	}
	for _, id := range []string{"r3", "r4", "r5"} {
		if e := got[id]; e.ActorRemoved || e.ActorName != "" {
			t.Errorf("%s %+v", id, e)
		}
	}

	f.srv.SetAccountsDirectory(fakeDirectory{cause: "list"}, fakeGroups{})
	for _, e := range readPage(t, f.do(t, http.MethodGet, "/api/audit-records", "", admin)).Records {
		if e.ActorName != "" || e.ActorRemoved || e.SubjectName != "" {
			t.Errorf("names with the directory down: %+v", e)
		}
	}
	if n := len(f.records(slog.LevelWarn, "api: audit record names left out: the account directory could not be read")); n != 1 {
		t.Errorf("%d WARN records", n)
	}

	f.srv.history = failingReader{}
	w := f.do(t, http.MethodGet, "/api/audit-records", "", admin)
	e := coded(t, w)
	if w.Code != http.StatusServiceUnavailable || e.Code != "audit_unavailable" || e.Error != "Rasputin can't read the history right now. Try again." {
		t.Errorf("store down: %d %+v", w.Code, e)
	}
	logs := f.records(slog.LevelError, "api: the audit record could not be read")
	if len(logs) != 1 || attrs(logs[0])["correlation_id"] != e.CorrelationID || attrs(logs[0])["err"] == "" {
		t.Errorf("ERROR records %v", logs)
	}
}

// TC-322-38: NewServer refuses a nil recorder or a nil reader.
func TestNewServer_TC322_38_RefusesNilAudit(t *testing.T) {
	f := newAPIFixture(t)
	for name, c := range map[string]struct {
		rec  AuditRecorder
		read AuditReader
	}{"audit recorder": {nil, f.srv.history}, "audit reader": {f.srv.rec, nil}} {
		srv, err := NewServer(f.jobsStore, f.runner, f.inv, inventory.NewService(f.inv, f.nc, slog.New(slog.DiscardHandler)), f.fw, f.fwSvc, f.appsStore, f.metricsStore, f.updStore, f.verifier,
			f.bundleDir, f.srv.trustDir, f.mesh, f.bmcSvc, f.setupSvc, f.authSvc, nil, f.srv.busTokens, f.nc,
			f.srv.bus, f.srv.operatorSecrets, f.srv.nodeApps, f.srv.bmcCSR, f.srv.log, f.srv.newCorrelationID, c.rec, c.read)
		if err == nil || srv != nil || !strings.Contains(err.Error(), name) {
			t.Errorf("nil %s: %v, %v", name, srv, err)
		}
	}
}
