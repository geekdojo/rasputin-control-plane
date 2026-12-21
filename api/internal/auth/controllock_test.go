package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// lockMux registers the real route shapes as the api server's router does
// (geekdojo/geekdojo-brain#1020, F-1020-05): its control shapes behind
// RequireSession(ControlLock(ok)), its view and self shapes behind
// RequireSession alone.
func lockMux(svc *Service) *http.ServeMux {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux := http.NewServeMux()
	for _, p := range []string{
		"POST /api/nodes/{id}/reboot", "PUT /api/settings", "PATCH /api/settings", "DELETE /api/apps/{id}", "GET /ws/bmc/{nodeId}/sol",
	} {
		mux.Handle(p, svc.RequireSession(svc.ControlLock(ok)))
	}
	for _, p := range []string{"GET /api/nodes", "POST /api/auth/logout", "GET /ws/jobs", "GET /ws/alerts"} {
		mux.Handle(p, svc.RequireSession(ok))
	}
	return mux
}

// TC-987-34, carried over by TC-1020-21: while the gate refuses, every
// control route answers 423 with its code and sentence, a plain GET passes, the
// serial console's upgrade is refused, a view socket passes, and each
// refusal logs auth.control_locked with the method and route; with the gate
// allowing, or none set, everything passes.
func TestControlLock(t *testing.T) {
	f := newAuthFixture(t)
	sess := consoleCookie(t, f, Principal{Sub: "alice-sub", Name: "alice", Roles: []string{"admin"}})
	mux := lockMux(f.svc)
	send := func(method, path string, upgrade bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, nil)
		r.AddCookie(sess)
		if upgrade {
			r.Header.Set("Connection", "Upgrade")
			r.Header.Set("Upgrade", "websocket")
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	type req struct {
		method, path string
		upgrade      bool
		locked       bool
	}
	cases := []req{
		{http.MethodPost, "/api/nodes/n1/reboot", false, true},
		{http.MethodPut, "/api/settings", false, true},
		{http.MethodPatch, "/api/settings", false, true},
		{http.MethodDelete, "/api/apps/a", false, true},
		{http.MethodGet, "/ws/bmc/n1/sol", true, true},
		{http.MethodGet, "/api/nodes", false, false},
		{http.MethodGet, "/ws/jobs", true, false},
		{http.MethodGet, "/ws/alerts", true, false},
		{http.MethodPost, "/api/auth/logout", false, false},
	}
	// No gate: all pass.
	for _, c := range cases {
		if w := send(c.method, c.path, c.upgrade); w.Code != http.StatusOK {
			t.Errorf("no gate: %s %s = %d", c.method, c.path, w.Code)
		}
	}
	if f.svc.HasControlGate() {
		t.Error("a gate is reported before one is set")
	}
	log, rec := logkittest.New()
	f.svc.SetControlGate(func(context.Context) error { return errors.New("differs") }, log)
	for _, c := range cases {
		w := send(c.method, c.path, c.upgrade)
		if !c.locked {
			if w.Code != http.StatusOK {
				t.Errorf("locked: %s %s = %d, want 200", c.method, c.path, w.Code)
			}
			continue
		}
		body := w.Body.String()
		if w.Code != http.StatusLocked || !strings.Contains(body, `"code":"signin_rules_differ"`) ||
			!strings.Contains(body, "Administrator tools are locked because Rasputin's sign-in rules differ from its settings. They unlock when Rasputin restores them; see Alerts.") {
			t.Errorf("locked: %s %s = %d %s", c.method, c.path, w.Code, body)
		}
	}
	recs := rec.Matching(slog.LevelInfo, "A control request was refused: the sign-in rules differ from Rasputin's.")
	if len(recs) != 5 {
		t.Errorf("%d auth.control_locked records, want 5:\n%s", len(recs), rec.Text())
	}
	if !strings.Contains(rec.Text(), "route=GET /ws/bmc/{nodeId}/sol") || !strings.Contains(rec.Text(), "method=POST") {
		t.Errorf("the records lack the method or the route:\n%s", rec.Text())
	}
	// F-987-19: a gate locking while Rasputin applies its rules answers its
	// own code and sentence, never the differing one.
	applyingLog, applyingRec := logkittest.New()
	f.svc.SetControlGate(func(context.Context) error { return fmt.Errorf("start: %w", applyingErr{}) }, applyingLog)
	for _, c := range cases {
		w := send(c.method, c.path, c.upgrade)
		if !c.locked {
			if w.Code != http.StatusOK {
				t.Errorf("applying: %s %s = %d, want 200", c.method, c.path, w.Code)
			}
			continue
		}
		body := w.Body.String()
		if w.Code != http.StatusLocked || !strings.Contains(body, `"code":"signin_rules_applying"`) ||
			!strings.Contains(body, "Administrator tools are locked while Rasputin applies its sign-in rules. They unlock when it finishes.") ||
			strings.Contains(body, "see Alerts") {
			t.Errorf("applying: %s %s = %d %s", c.method, c.path, w.Code, body)
		}
	}
	// F-987-27: the record says Rasputin is applying its rules, never that
	// they differ, and keeps the event, method and route.
	if recs := applyingRec.Matching(slog.LevelInfo, "A control request was refused: Rasputin is applying its sign-in rules."); len(recs) != 5 {
		t.Errorf("%d applying auth.control_locked records, want 5:\n%s", len(recs), applyingRec.Text())
	}
	if recs := applyingRec.Matching(slog.LevelInfo, "differ"); len(recs) != 0 {
		t.Errorf("an applying refusal was logged as differing:\n%s", applyingRec.Text())
	}
	if txt := applyingRec.Text(); !strings.Contains(txt, "event=auth.control_locked") || !strings.Contains(txt, "route=GET /ws/bmc/{nodeId}/sol") || !strings.Contains(txt, "method=POST") {
		t.Errorf("the applying records lack the event, method or route:\n%s", txt)
	}
	f.svc.SetControlGate(func(context.Context) error { return nil }, log)
	for _, c := range cases {
		if w := send(c.method, c.path, c.upgrade); w.Code != http.StatusOK {
			t.Errorf("gate allows: %s %s = %d", c.method, c.path, w.Code)
		}
	}
	// A request with no session is still 401, never 423.
	f.svc.SetControlGate(func(context.Context) error { return errors.New("differs") }, nil)
	r := httptest.NewRequest(http.MethodPost, "/api/nodes/n1/reboot", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("no session: %d, want 401", w.Code)
	}
	if !f.svc.HasControlGate() {
		t.Error("the gate set is not reported")
	}
}

// applyingErr is a gate error locking control while Rasputin applies its
// sign-in rules, as converge.ErrSignInRulesApplying is.
type applyingErr struct{}

func (applyingErr) Error() string         { return "applying" }
func (applyingErr) ControlApplying() bool { return true }

// reasonErr is a gate error naming its own cause (lockReason); applying
// also makes it an applyingLock.
type reasonErr struct {
	code, sentence, msg string
	applying            bool
}

func (e reasonErr) Error() string                               { return "reason" }
func (e reasonErr) ControlLockReason() (string, string, string) { return e.code, e.sentence, e.msg }
func (e reasonErr) ControlApplying() bool                       { return e.applying }

// TC-1195-25 and TC-1195-26 (geekdojo/geekdojo-brain#1195, F-1195-04):
// today's two 423 bodies are byte-for-byte unchanged, against literals
// written here and never read from the package's constants; a gate error
// naming its own reason answers exactly {"code":c,"error":s}, code first,
// with one INFO record carrying its message, also when wrapped and when it
// is also an applying lock. View and self routes pass, and no session is
// still 401.
func TestControlLock_ReasonAndGoldenBodies(t *testing.T) {
	const (
		differBody   = `{"code":"signin_rules_differ","error":"Administrator tools are locked because Rasputin's sign-in rules differ from its settings. They unlock when Rasputin restores them; see Alerts."}`
		differMsg    = "A control request was refused: the sign-in rules differ from Rasputin's."
		applyingBody = `{"code":"signin_rules_applying","error":"Administrator tools are locked while Rasputin applies its sign-in rules. They unlock when it finishes."}`
		applyingMsg  = "A control request was refused: Rasputin is applying its sign-in rules."
	)
	reason := reasonErr{code: "c", sentence: "s", msg: "m"}
	f := newAuthFixture(t)
	sess := consoleCookie(t, f, Principal{Sub: "alice-sub", Name: "alice", Roles: []string{"admin"}})
	mux := lockMux(f.svc)
	send := func(method, path string, cookie bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, nil)
		if cookie {
			r.AddCookie(sess)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	for _, c := range []struct {
		name      string
		err       error
		body, msg string
	}{
		{"TC-1195-25 plain", errors.New("differs"), differBody, differMsg},
		{"TC-1195-25 wrapped", fmt.Errorf("check: %w", errors.New("differs")), differBody, differMsg},
		{"TC-1195-25 applying", fmt.Errorf("start: %w", applyingErr{}), applyingBody, applyingMsg},
		{"TC-1195-26 reason", reason, `{"code":"c","error":"s"}`, "m"},
		{"TC-1195-26 wrapped reason", fmt.Errorf("gate: %w", reason), `{"code":"c","error":"s"}`, "m"},
		{"TC-1195-26 reason and applying", reasonErr{code: "c", sentence: "s", msg: "m", applying: true}, `{"code":"c","error":"s"}`, "m"},
	} {
		log, rec := logkittest.New()
		gateErr := c.err
		f.svc.SetControlGate(func(context.Context) error { return gateErr }, log)
		w := send(http.MethodPost, "/api/nodes/n1/reboot", true)
		if w.Code != http.StatusLocked || w.Body.String() != c.body {
			t.Errorf("%s: %d %s, want 423 %s", c.name, w.Code, w.Body.String(), c.body)
		}
		recs := rec.Matching(slog.LevelInfo, c.msg)
		if len(recs) != 1 || !strings.Contains(rec.Text(), "event=auth.control_locked") ||
			!strings.Contains(rec.Text(), "method=POST") || !strings.Contains(rec.Text(), "route=POST /api/nodes/{id}/reboot") {
			t.Errorf("%s: records:\n%s", c.name, rec.Text())
		}
		for _, p := range []string{"/api/nodes"} {
			if w := send(http.MethodGet, p, true); w.Code != http.StatusOK {
				t.Errorf("%s: GET %s = %d", c.name, p, w.Code)
			}
		}
		if w := send(http.MethodPost, "/api/auth/logout", true); w.Code != http.StatusOK {
			t.Errorf("%s: logout = %d", c.name, w.Code)
		}
		if w := send(http.MethodPost, "/api/nodes/n1/reboot", false); w.Code != http.StatusUnauthorized {
			t.Errorf("%s: no session = %d, want 401", c.name, w.Code)
		}
	}
	if differBody != controlLockedBody || applyingBody != controlApplyingBody {
		t.Error("TC-1195-25: a body constant drifted from its golden literal")
	}
}
