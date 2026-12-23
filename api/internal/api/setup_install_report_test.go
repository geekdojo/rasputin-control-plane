package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/setup"
	"github.com/geekdojo/rasputin-control-plane/api/internal/setup/setuptest"
)

// POST /api/setup/install-report and the installReportPending field of
// GET /api/setup/state (geekdojo/geekdojo-brain#1209), through the real
// router, the real session gate and the real settings store.

const installReportPath = "/api/setup/install-report"

// readyForFinish satisfies every required wizard step: an account exists,
// the cluster is named and a mode is chosen.
func (f *apiFixture) readyForFinish(t *testing.T) {
	t.Helper()
	if err := f.authStore.CreateUser(f.ctx, &auth.User{ID: []byte("u-ada"), Name: "ada", DisplayName: "Ada", CreatedAt: time.Now()}); err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := f.setupSvc.SetInstallName(f.ctx, "home"); err != nil {
		t.Fatalf("install name: %v", err)
	}
	if err := f.setupSvc.SetMode(f.ctx, string(setup.ModeLANPeer)); err != nil {
		t.Fatalf("mode: %v", err)
	}
}

// finishSetup posts Finish as admin and requires a 200.
func (f *apiFixture) finishSetup(t *testing.T, c *http.Cookie) {
	t.Helper()
	if w := f.do(t, http.MethodPost, "/api/setup/complete", "", c); w.Code != http.StatusOK {
		t.Fatalf("finish: %d %s", w.Code, w.Body.String())
	}
}

// pendingCluster is a fixture whose first Finish has run, and an admin cookie.
func pendingCluster(t *testing.T) (*apiFixture, *http.Cookie) {
	t.Helper()
	f := newAPIFixture(t)
	c := f.authenticate(t)
	f.readyForFinish(t)
	f.finishSetup(t, c)
	return f, c
}

// reportValue is the stored setup.install_report value.
func (f *apiFixture) reportValue(t *testing.T) string {
	t.Helper()
	v, err := f.setupSvc.Store().Get(f.ctx, setup.KeyInstallReport)
	if err != nil {
		t.Fatalf("read %s: %v", setup.KeyInstallReport, err)
	}
	return v
}

// statePending reads GET /api/setup/state unauthenticated and returns
// installReportPending, failing when the field is missing.
func (f *apiFixture) statePending(t *testing.T) bool {
	t.Helper()
	w := f.do(t, http.MethodGet, "/api/setup/state", "", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("state: %d %s", w.Code, w.Body.String())
	}
	return bodyPending(t, w.Body.Bytes())
}

func bodyPending(t *testing.T, body []byte) bool {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	v, ok := m["installReportPending"].(bool)
	if !ok {
		t.Fatalf("no boolean installReportPending in %s", body)
	}
	return v
}

// TC-1209-12: the unauthenticated state carries only the boolean, never the
// choice or the source.
func TestInstallReport_TC_1209_12_StateExposesOnlyTheBoolean(t *testing.T) {
	decided, c := pendingCluster(t)
	if w := decided.do(t, http.MethodPost, installReportPath, `{"choice":"report","source":"youtube"}`, c); w.Code != http.StatusOK {
		t.Fatalf("decide: %d %s", w.Code, w.Body.String())
	}
	if v := decided.reportValue(t); v != "reported:youtube" {
		t.Fatalf("stored %q", v)
	}
	pending, _ := pendingCluster(t)
	for name, tc := range map[string]struct {
		f    *apiFixture
		want bool
	}{"decided": {decided, false}, "pending": {pending, true}} {
		w := tc.f.do(t, http.MethodGet, "/api/setup/state", "", nil)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d", name, w.Code)
		}
		if got := bodyPending(t, w.Body.Bytes()); got != tc.want {
			t.Errorf("%s: installReportPending %v, want %v", name, got, tc.want)
		}
		body := w.Body.String()
		for _, s := range []string{"youtube", "reported", "skipped", "install_report"} {
			if strings.Contains(body, s) {
				t.Errorf("%s: the state carries %q: %s", name, s, body)
			}
		}
	}
}

// TC-1209-13: Finish, state, decision, state.
func TestInstallReport_TC_1209_13_RoundTrip(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	f.readyForFinish(t)
	f.finishSetup(t, c)
	if !f.statePending(t) {
		t.Error("not pending after Finish")
	}
	w := f.do(t, http.MethodPost, installReportPath, `{"choice":"report","source":"search"}`, c)
	if w.Code != http.StatusOK {
		t.Fatalf("decide: %d %s", w.Code, w.Body.String())
	}
	var st setup.State
	if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil || !st.Completed {
		t.Errorf("decision body is not a completed SetupState: %v %s", err, w.Body.String())
	}
	if bodyPending(t, w.Body.Bytes()) {
		t.Error("decision answered pending")
	}
	if f.statePending(t) {
		t.Error("pending after the decision")
	}
}

// TC-1209-14: a failed Finish never arms, and a decision then records nothing.
func TestInstallReport_TC_1209_14_FailedFinishNeverArms(t *testing.T) {
	f := newAPIFixture(t)
	c := f.authenticate(t)
	if w := f.do(t, http.MethodPost, "/api/setup/complete", "", c); w.Code != http.StatusPreconditionFailed {
		t.Fatalf("finish: %d, want 412", w.Code)
	}
	if f.statePending(t) {
		t.Error("pending after a failed Finish")
	}
	w := f.do(t, http.MethodPost, installReportPath, `{"choice":"skip"}`, c)
	if w.Code != http.StatusOK || bodyPending(t, w.Body.Bytes()) {
		t.Errorf("decide: %d %s, want 200 with pending false", w.Code, w.Body.String())
	}
	if f.statePending(t) {
		t.Error("pending after the decision")
	}
	if v := f.reportValue(t); v != "" {
		t.Errorf("stored %q, want no row", v)
	}
}

// TC-1209-15: repeat submissions and a second administrator over HTTP.
func TestInstallReport_TC_1209_15_RepeatAndSecondAdmin(t *testing.T) {
	f, a := pendingCluster(t)
	b := f.authenticateAs(t, "sub-bob", "bob", "admin")
	for _, step := range []struct {
		c    *http.Cookie
		body string
	}{
		{a, `{"choice":"report","source":"social"}`},
		{b, `{"choice":"report","source":"other"}`},
		{a, `{"choice":"skip"}`},
	} {
		w := f.do(t, http.MethodPost, installReportPath, step.body, step.c)
		if w.Code != http.StatusOK || bodyPending(t, w.Body.Bytes()) {
			t.Errorf("%s: %d %s, want 200 with pending false", step.body, w.Code, w.Body.String())
		}
	}
	if v := f.reportValue(t); v != "reported:social" {
		t.Errorf("stored %q, want reported:social", v)
	}
}

// TC-1209-16: bad bodies answer a safe 400 and log the refusal.
func TestInstallReport_TC_1209_16_BadBodies(t *testing.T) {
	f, c := pendingCluster(t)
	for _, body := range []string{
		`not json`,
		`{}`,
		`{"choice":"accept"}`,
		`{"choice":"report","source":"tv"}`,
		`{"choice":"report","source":"../../etc"}`,
	} {
		w := f.do(t, http.MethodPost, installReportPath, body, c)
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", body, w.Code)
			continue
		}
		e := coded(t, w)
		if e.Code != "invalid_request" || e.CorrelationID == "" ||
			e.Error != "Rasputin didn't recognise that answer. Choose an option from the list, or none." {
			t.Errorf("%s: body %+v", body, e)
		}
		for _, leak := range []string{"invalid character", "install-report decision", "json"} {
			if strings.Contains(w.Body.String(), leak) {
				t.Errorf("%s: the body carries %q: %s", body, leak, w.Body.String())
			}
		}
		recs := f.logs.withAttr("correlation_id", e.CorrelationID)
		found := false
		for _, r := range recs {
			a := attrs(r)
			if r.Level == slog.LevelWarn && r.Message == "api: request refused" && a["route"] == "POST "+installReportPath {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: no WARN refusal record under %s", body, e.CorrelationID)
		}
	}
	if v := f.reportValue(t); v != "pending" {
		t.Errorf("stored %q, want pending", v)
	}
}

// TC-1209-17: the route floor: no session, a viewer and an operator are
// refused, and the value stays pending. The matrix entry is in
// routes_matrix_test.go.
func TestInstallReport_TC_1209_17_RouteFloor(t *testing.T) {
	f, _ := pendingCluster(t)
	body := `{"choice":"report","source":"search"}`
	if w := f.do(t, http.MethodPost, installReportPath, body, nil); w.Code != http.StatusUnauthorized {
		t.Errorf("no session: %d, want 401", w.Code)
	}
	viewer := f.authenticateAs(t, "sub-vera", "vera", "viewer")
	w := f.do(t, http.MethodPost, installReportPath, body, viewer)
	wantRefused(t, "viewer", w, "route_not_permitted")
	if w.Code == http.StatusForbidden {
		if e := coded(t, w); e.Error != "You don't have permission to do this." {
			t.Errorf("viewer: sentence %q", e.Error)
		}
	}
	operator := f.authenticateAs(t, "sub-otto", "otto", "operator")
	if w := f.do(t, http.MethodPost, installReportPath, body, operator); w.Code != http.StatusForbidden {
		t.Errorf("operator: %d, want 403", w.Code)
	}
	if v := f.reportValue(t); v != "pending" {
		t.Errorf("stored %q, want pending", v)
	}
	if wantClass["POST "+installReportPath] != "op:setup.install_report" {
		t.Errorf("the route matrix classes the route %q", wantClass["POST "+installReportPath])
	}
}

// TC-1209-18: a store failure answers a safe 500; the cause is only in the log.
func TestInstallReport_TC_1209_18_StoreFailureIsSafe(t *testing.T) {
	cases := []struct {
		name       string
		breakStore func(t *testing.T, dbPath string)
	}{
		// The decision is written, then the state read after it fails.
		{"state read fails", func(t *testing.T, dbPath string) {
			setuptest.UnreadableKey(t, dbPath, setup.KeyInstallReport)
		}},
		// The decision write itself fails (F-1209-14).
		{"decision write fails", refuseInstallReportWrites},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, c := pendingCluster(t)
			tc.breakStore(t, filepath.Join(f.dir, "setup.db"))
			w := f.do(t, http.MethodPost, installReportPath, `{"choice":"report","source":"search"}`, c)
			if w.Code != http.StatusInternalServerError {
				t.Fatalf("%d %s, want 500", w.Code, w.Body.String())
			}
			e := coded(t, w)
			if e.Code != "install_report_unavailable" || e.Error != "Rasputin couldn't save your choice. Try again." || e.CorrelationID == "" {
				t.Errorf("body %+v", e)
			}
			if strings.Contains(strings.ToLower(w.Body.String()), "sql") || strings.Contains(w.Body.String(), setup.KeyInstallReport) {
				t.Errorf("the body carries the cause: %s", w.Body.String())
			}
			var cause string
			for _, r := range f.logs.withAttr("correlation_id", e.CorrelationID) {
				if r.Level == slog.LevelWarn {
					cause = attrs(r)["cause"]
				}
			}
			if !strings.Contains(cause, setup.KeyInstallReport) {
				t.Errorf("WARN cause %q does not carry the store error", cause)
			}
		})
	}
}

// refuseInstallReportWrites makes every UPDATE of the install-report row
// fail, so the store's CompareAndSet returns an error.
func refuseInstallReportWrites(t *testing.T, dbPath string) {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatalf("open %s: %v", dbPath, err)
	}
	defer func() { _ = db.Close() }()
	const stmt = `CREATE TRIGGER refuse_install_report BEFORE UPDATE ON settings
		WHEN OLD.key = '` + setup.KeyInstallReport + `'
		BEGIN SELECT RAISE(ABORT, 'write refused by the test'); END`
	if _, err := db.ExecContext(context.Background(), stmt); err != nil {
		t.Fatalf("%s: %v", stmt, err)
	}
}

// TC-1209-19: one INFO decision record, with no identifying field.
func TestInstallReport_TC_1209_19_DecisionLogLine(t *testing.T) {
	f, a := pendingCluster(t)
	b := f.authenticateAs(t, "sub-bob", "bob", "admin")
	if w := f.do(t, http.MethodPost, installReportPath, `{"choice":"report","source":"directory"}`, a); w.Code != http.StatusOK {
		t.Fatalf("A: %d", w.Code)
	}
	if w := f.do(t, http.MethodPost, installReportPath, `{"choice":"skip"}`, b); w.Code != http.StatusOK {
		t.Fatalf("B: %d", w.Code)
	}
	recs := f.records(slog.LevelInfo, "setup.install_report.decided")
	if len(recs) != 1 {
		t.Fatalf("%d decision records, want 1", len(recs))
	}
	got := attrs(recs[0])
	if got["choice"] != "report" || got["source"] != "directory" || got["correlation_id"] == "" {
		t.Errorf("attrs %v", got)
	}
	if len(got) != 3 {
		t.Errorf("attrs %v, want only choice, source and correlation_id", got)
	}
	for _, v := range got {
		for _, who := range []string{"sub-alice", "alice", "sub-bob", "bob", "test1", "@"} {
			if strings.Contains(v, who) {
				t.Errorf("a field carries %q: %v", who, got)
			}
		}
	}
}

// failingTransport records and fails every outbound request.
type failingTransport struct {
	mu   sync.Mutex
	urls []string
}

func (f *failingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.urls = append(f.urls, r.URL.String())
	return nil, errors.New("outbound request in a test")
}

// TC-1209-20 (F-1209-01): Finish and a decision make no outbound request.
// Not parallel: it replaces the process's default transport.
func TestInstallReport_TC_1209_20_NoOutboundRequest(t *testing.T) {
	reportF := newAPIFixture(t)
	skipF := newAPIFixture(t)
	tr := &failingTransport{}
	real := http.DefaultTransport
	http.DefaultTransport = tr
	t.Cleanup(func() { http.DefaultTransport = real })

	for _, run := range []struct {
		f    *apiFixture
		body string
	}{
		{reportF, `{"choice":"report","source":"youtube"}`},
		{skipF, `{"choice":"skip"}`},
	} {
		c := run.f.authenticate(t)
		run.f.readyForFinish(t)
		run.f.finishSetup(t, c)
		if w := run.f.do(t, http.MethodPost, installReportPath, run.body, c); w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", run.body, w.Code, w.Body.String())
		}
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if len(tr.urls) != 0 {
		t.Errorf("outbound requests: %v", tr.urls)
	}
}

// TC-1209-20 (F-1209-01): the setup package cannot make an HTTP request at
// all: neither net/http nor crypto/tls is among its dependencies.
func TestInstallReport_TC_1209_20_SetupHasNoHTTPClient(t *testing.T) {
	cmd := exec.Command("go", "list", "-deps", ".")
	cmd.Dir = filepath.Join("..", "setup")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	deps := strings.Fields(string(out))
	if len(deps) == 0 {
		t.Fatal("go list printed no dependencies")
	}
	for _, d := range deps {
		if d == "net/http" || d == "crypto/tls" {
			t.Errorf("internal/setup depends on %s", d)
		}
	}
}
