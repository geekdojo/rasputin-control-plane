package api

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/doors"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/radius"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// fakeNet is the network credentials as the routes see them: it records
// what each check was given, refuses with err, and hands out files from a
// real Downloads.
type fakeNet struct {
	mu      sync.Mutex
	err     error
	checks  int
	sub     string
	session auth.SessionRef
	values  []string // the password, or the platform, name and import password
	dl      *radius.Downloads
}

func (f *fakeNet) CheckPassword(_ context.Context, p auth.Principal, pw secret.Value) (*radius.PasswordPayload, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.checks++
	f.sub, f.session, f.values = p.Sub, p.Session, []string{string(pw.Reveal())}
	if f.err != nil {
		return nil, f.err
	}
	return &radius.PasswordPayload{Sub: p.Sub, Password: pw}, nil
}

func (f *fakeNet) CheckIssue(_ context.Context, p auth.Principal, in radius.IssueRequest) (*radius.IssuePayload, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.checks++
	f.sub, f.session = p.Sub, p.Session
	f.values = []string{string(in.Platform), in.Name, string(in.ImportPassword.Reveal())}
	if f.err != nil {
		return nil, f.err
	}
	return &radius.IssuePayload{Sub: p.Sub, Request: in, Session: p.Session}, nil
}

func (f *fakeNet) TakeDownload(jobID, sub string, session auth.SessionRef) (radius.DeviceFile, bool) {
	return f.dl.Take(jobID, sub, session)
}

// networkRoute is the api fixture with a console sign-in whose two network
// actions are installed, so PrepareAction can hold, and the fake
// credentials; with no credentials when unwired.
func networkRoute(t *testing.T, wired bool) (*apiFixture, *fakeNet) {
	t.Helper()
	f := newAPIFixture(t)
	table, err := doors.New("ci")
	if err != nil {
		t.Fatal(err)
	}
	si, err := auth.NewSignIn(auth.SignInDeps{Door: table.Home, Host: "ci.local", ClientID: flows.ConsoleClient, Realm: "rasputin",
		Exchanger: unusedExchange{}, Verifier: unusedTokens{}, Ender: unusedEnder{}, Ready: readyNow{}, Sessions: f.sessions,
		Cookies: auth.ConsoleCookies(), Landing: auth.ConsoleLanding(),
		Console: &auth.ConsoleCallback{FirstRun: f.authSvc, Claimer: unusedClaimer{}, Claims: f.sessions, Observer: unusedObserver{},
			FirstAdmins: unusedFirstAdmins{}, FirstAdmin: unusedGive{}},
		Setup: &fakeSetup{}, CodesSetup: &fakeCodes{}, RequireMFA: unusedRequire{},
		Actions: map[string]auth.Action{accounts.KindSetNetworkPassword: noopAction{}, accounts.KindIssueDeviceCertificate: noopAction{}},
		Clock:   syncedClock{}, Now: time.Now, Rand: rand.Reader, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	f.authSvc.SetSignIn(si)
	n := &fakeNet{dl: radius.NewDownloads()}
	if wired {
		f.srv.SetNetworkCredentials(n)
	}
	return f, n
}

// postJSON posts body with a JSON content type.
func postJSON(f *apiFixture, path, body string, cookie *http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if cookie != nil {
		req.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, req)
	return w
}

// sessionOf is the console session cookie's SessionRef, as the gate
// resolves it.
func sessionOf(t *testing.T, f *apiFixture, c *http.Cookie) auth.SessionRef {
	t.Helper()
	p, ok, err := f.sessions.Resolve(t.Context(), secret.New([]byte(c.Value)))
	if err != nil || !ok {
		t.Fatalf("resolve: %v %v", ok, err)
	}
	return p.Session
}

func (f *apiFixture) jobCount(t *testing.T) int {
	t.Helper()
	f.runner.Wait()
	js, err := f.jobsStore.ListJobs(t.Context(), 100)
	if err != nil {
		t.Fatal(err)
	}
	return len(js)
}

const (
	netPw       = "network-pw-SENTINEL-1044"
	netImportPw = "import-pw-SENTINEL-1044"
	netName     = "name-SENTINEL-1044"
)

var netCertBody = `{"platform":"apple","name":"` + netName + `","importPassword":"` + netImportPw + `"}`

// TC-1044-06 (the handler's half): a valid request answers 200 with the
// fresh sign-in's start, prepares it, and submits nothing; the check was
// given the caller's own account and console session and the values.
func TestNetworkRoutes_FreshSignInFirst_TC1044_06(t *testing.T) {
	f, n := networkRoute(t, true)
	alice := f.authenticateAs(t, "sub-alice", "alice")
	for _, tc := range []struct {
		path, body, kind string
		values           []string
	}{
		{"/api/me/network/password", `{"password":"` + netPw + `"}`, accounts.KindSetNetworkPassword, []string{netPw}},
		{"/api/me/network/certificates", netCertBody, accounts.KindIssueDeviceCertificate, []string{"apple", netName, netImportPw}},
	} {
		w := postJSON(f, tc.path, tc.body, alice)
		if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"next":"/api/auth/signin?action=`+tc.kind+`"}` ||
			pendingOf(w) == nil {
			t.Errorf("%s: %d %s", tc.path, w.Code, w.Body.String())
		}
		if n.sub != "sub-alice" || n.session != sessionOf(t, f, alice) || strings.Join(n.values, "|") != strings.Join(tc.values, "|") {
			t.Errorf("%s: check saw %s %+v %v", tc.path, n.sub, n.session, n.values)
		}
	}
	if c := f.jobCount(t); c != 0 {
		t.Errorf("%d jobs submitted", c)
	}
}

// TC-1044-01, -02 and -05 (the handler's half): a refusal for the grant is
// 403 not_permitted with its sentence, a rule's is 400
// network_password_refused, and an unreadable deny list is 503
// password_check_unavailable; none prepares a sign-in or submits a job.
func TestNetworkRoutes_Refusals_TC1044_01(t *testing.T) {
	f, n := networkRoute(t, true)
	alice := f.authenticateAs(t, "sub-alice", "alice")
	for _, tc := range []struct {
		err          error
		path, body   string
		status       int
		code, errMsg string
	}{
		{&radius.Refused{Code: radius.CodeNotPermitted, Sentence: "You don't have the join grant, so you can't get a Wi-Fi certificate."},
			"/api/me/network/certificates", netCertBody, 403, "not_permitted", "You don't have the join grant, so you can't get a Wi-Fi certificate."},
		{&radius.Refused{Code: radius.CodeNotPermitted, Sentence: "You don't have a network grant, so you can't set a network password."},
			"/api/me/network/password", `{"password":"` + netPw + `"}`, 403, "not_permitted", "You don't have a network grant, so you can't set a network password."},
		{&radius.Refused{Code: radius.CodePasswordRefused, Sentence: "That password is too common. Choose another."},
			"/api/me/network/password", `{"password":"` + netPw + `"}`, 400, "network_password_refused", "That password is too common. Choose another."},
		{radius.ErrDenyListUnreadable, "/api/me/network/password", `{"password":"` + netPw + `"}`, 503, "password_check_unavailable",
			"Rasputin can't check passwords right now, so the network password wasn't set."},
	} {
		n.err = tc.err
		w := postJSON(f, tc.path, tc.body, alice)
		e := coded(t, w)
		if w.Code != tc.status || e.Code != tc.code || e.Error != tc.errMsg {
			t.Errorf("%s %v: %d %+v", tc.path, tc.err, w.Code, e)
		}
		noFresh(t, tc.code, w)
	}
	if c := f.jobCount(t); c != 0 {
		t.Errorf("%d jobs", c)
	}
}

// TC-1044-23 (the handler's half) and TC-1044-17's handler records: each
// malformed body is 400 invalid_request, a service input refusal is 400
// with its sentence, a failed account or state read is 503
// identity_not_ready, and no session is 401; each refusal logs a fixed
// cause and never the body.
func TestNetworkRoutes_Boundary_TC1044_23(t *testing.T) {
	f, n := networkRoute(t, true)
	alice := f.authenticateAs(t, "sub-alice", "alice")
	certBody := func(platform, name, pw string) string {
		b, _ := json.Marshal(map[string]string{"platform": platform, "name": name, "importPassword": pw})
		return string(b)
	}
	for _, tc := range []struct {
		what, path, body string
		err              error
		status           int
		code             string
	}{
		{"no password", "/api/me/network/password", `{}`, nil, 400, "invalid_request"},
		{"a number", "/api/me/network/password", `{"password":15}`, nil, 400, "invalid_request"},
		{"an extra field", "/api/me/network/password", `{"password":"` + netPw + `","accountId":"sub-bob"}`, nil, 400, "invalid_request"},
		{"two objects", "/api/me/network/password", `{"password":"` + netPw + `"}{}`, nil, 400, "invalid_request"},
		{"no import password", "/api/me/network/certificates", `{"platform":"linux","name":"` + netName + `"}`, nil, 400, "invalid_request"},
		{"android", "/api/me/network/certificates", certBody("android", netName, netImportPw),
			&radius.Refused{Code: radius.CodeInvalid, Sentence: "Choose apple, windows or linux as the device's platform."}, 400, "invalid_request"},
		{"empty import password", "/api/me/network/certificates", certBody("linux", netName, ""),
			&radius.Refused{Code: radius.CodeInvalid, Sentence: "An import password must be at least 8 characters."}, 400, "invalid_request"},
		{"identity down", "/api/me/network/certificates", netCertBody, fmt.Errorf("%w: down", radius.ErrCheckUnavailable), 503, "identity_not_ready"},
		{"identity down (password)", "/api/me/network/password", `{"password":"` + netPw + `"}`,
			fmt.Errorf("%w: down", radius.ErrCheckUnavailable), 503, "identity_not_ready"},
	} {
		n.err = tc.err
		w := postJSON(f, tc.path, tc.body, alice)
		e := coded(t, w)
		if w.Code != tc.status || e.Code != tc.code || e.Error == "" {
			t.Errorf("%s: %d %+v", tc.what, w.Code, e)
		}
		var r *radius.Refused
		if errors.As(tc.err, &r) && e.Error != r.Sentence {
			t.Errorf("%s: sentence %q, want %q", tc.what, e.Error, r.Sentence)
		}
		noFresh(t, tc.what, w)
	}
	for _, p := range []string{"/api/me/network/password", "/api/me/network/certificates", "/api/me/network/certificates/j1/download"} {
		if w := postJSON(f, p, `{}`, nil); w.Code != http.StatusUnauthorized {
			t.Errorf("%s with no session: %d", p, w.Code)
		}
	}
	f.logs.mu.Lock()
	defer f.logs.mu.Unlock()
	for _, rec := range f.logs.recs {
		text := rec.Message + fmt.Sprint(attrs(rec))
		for _, s := range []string{netPw, netImportPw, netName} {
			if strings.Contains(text, s) {
				t.Errorf("a record holds the body: %s", text)
			}
		}
	}
}

// TC-1044-22 (the routes' half): with the credentials not installed, as
// with the identity service off, every route answers 503.
func TestNetworkRoutes_Unwired_TC1044_22(t *testing.T) {
	f, _ := networkRoute(t, false)
	alice := f.authenticateAs(t, "sub-alice", "alice")
	for _, tc := range []struct{ path, body string }{
		{"/api/me/network/password", `{"password":"` + netPw + `"}`},
		{"/api/me/network/certificates", netCertBody},
		{"/api/me/network/certificates/j1/download", ``},
	} {
		w := postJSON(f, tc.path, tc.body, alice)
		if e := coded(t, w); w.Code != http.StatusServiceUnavailable || e.Code != "identity_not_ready" {
			t.Errorf("%s: %d %+v", tc.path, w.Code, e)
		}
	}
}

// TC-1044-13 (the routes' half) and TC-1044-24: the owner's session gets
// the file once with no-store, its content type and an attachment; a
// second fetch, another account and the owner's other session get 404.
// The download is recorded by the gate: started and its outcome, with the
// owner as actor and subject and the job id as target.
func TestNetworkDownload_TC1044_13(t *testing.T) {
	f, n := networkRoute(t, true)
	alice := f.authenticateAs(t, "sub-alice", "alice")
	bob := f.authenticateAs(t, "sub-bob", "bob")
	v, err := f.sessions.Create(f.ctx, auth.Principal{Sub: "sub-alice", Name: "alice", Session: auth.SessionRef{SID: "sid-alice-2"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Destroy)
	alice2 := &http.Cookie{Name: auth.SessionCookieName, Value: string(v.Reveal())}
	for _, tc := range []struct{ job, ct, name string }{
		{"job-win", radius.ContentTypePKCS12, "rasputin-wifi.p12"},
		{"job-apple", radius.ContentTypeAppleProfile, "rasputin-wifi.mobileconfig"},
	} {
		n.dl.Put(tc.job, "sub-alice", sessionOf(t, f, alice), radius.DeviceFile{FileName: tc.name, ContentType: tc.ct, Body: []byte("FILE-" + tc.job)})
		path := "/api/me/network/certificates/" + tc.job + "/download"
		for what, c := range map[string]*http.Cookie{"Bob": bob, "Alice's other session": alice2} {
			if w := postJSON(f, path, ``, c); w.Code != http.StatusNotFound {
				t.Errorf("%s %s: %d", tc.job, what, w.Code)
			}
		}
		w := postJSON(f, path, ``, alice)
		h := w.Header()
		if w.Code != http.StatusOK || w.Body.String() != "FILE-"+tc.job || h.Get("Cache-Control") != "no-store" ||
			h.Get("Content-Type") != tc.ct || h.Get("Content-Disposition") != `attachment; filename=`+tc.name ||
			h.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: %d %q %v", tc.job, w.Code, w.Body.String(), h)
		}
		if w := postJSON(f, path, ``, alice); w.Code != http.StatusNotFound {
			t.Errorf("%s: second fetch %d", tc.job, w.Code)
		}
	}
	rs := f.auditRows(t, "action = ? AND actor = ? AND outcome IN ('started', 'succeeded')",
		"POST /api/me/network/certificates/{jobId}/download", "sub-alice")
	var started, succeeded int
	for _, r := range rs {
		if r.Subject != "sub-alice" || r.TargetKind != "jobId" || (r.TargetID != "job-win" && r.TargetID != "job-apple") {
			t.Errorf("record %+v", r)
		}
		if r.Outcome == "started" {
			started++
		} else {
			succeeded++
		}
	}
	// Two fetches each of two files, and Alice's other session's two.
	if started != 6 || succeeded != 2 {
		t.Errorf("%d started, %d succeeded: %+v", started, succeeded, rs)
	}
}

// probeNetworkPasswordIDOR (TC-1044-06's IDOR probe): Alice's request is
// checked for her own account and session; a body naming Bob is refused
// before any check.
func probeNetworkPasswordIDOR(t *testing.T) {
	f, n := networkRoute(t, true)
	alice := f.authenticateAs(t, "sub-alice", "alice")
	f.authenticateAs(t, "sub-bob", "bob")
	if w := postJSON(f, "/api/me/network/password", `{"password":"`+netPw+`","sub":"sub-bob"}`, alice); w.Code != http.StatusBadRequest {
		t.Errorf("a body naming Bob: %d", w.Code)
	}
	if n.checks != 0 {
		t.Error("a refused body was checked")
	}
	if w := postJSON(f, "/api/me/network/password?sub=sub-bob", `{"password":"`+netPw+`"}`, alice); w.Code != http.StatusOK || n.sub != "sub-alice" {
		t.Errorf("a query naming Bob: %d, checked for %s", w.Code, n.sub)
	}
}

// probeNetworkCertificateIDOR: as the password's, for a certificate.
func probeNetworkCertificateIDOR(t *testing.T) {
	f, n := networkRoute(t, true)
	alice := f.authenticateAs(t, "sub-alice", "alice")
	if w := postJSON(f, "/api/me/network/certificates", `{"platform":"linux","name":"x","importPassword":"y","accountId":"sub-bob"}`,
		alice); w.Code != http.StatusBadRequest || n.checks != 0 {
		t.Errorf("a body naming Bob: %d, %d checks", w.Code, n.checks)
	}
	if w := postJSON(f, "/api/me/network/certificates?accountId=sub-bob", netCertBody, alice); w.Code != http.StatusOK ||
		n.sub != "sub-alice" || n.session != sessionOf(t, f, alice) {
		t.Errorf("a query naming Bob: %d, checked for %s", w.Code, n.sub)
	}
}

// probeNetworkDownloadIDOR: Alice cannot fetch Bob's file by its job id.
func probeNetworkDownloadIDOR(t *testing.T) {
	f, n := networkRoute(t, true)
	alice := f.authenticateAs(t, "sub-alice", "alice")
	bob := f.authenticateAs(t, "sub-bob", "bob")
	n.dl.Put("job-bob", "sub-bob", sessionOf(t, f, bob), radius.DeviceFile{ContentType: radius.ContentTypePKCS12, Body: []byte("BOB")})
	if w := postJSON(f, "/api/me/network/certificates/job-bob/download", ``, alice); w.Code != http.StatusNotFound ||
		strings.Contains(w.Body.String(), "BOB") {
		t.Errorf("Alice fetched Bob's file: %d", w.Code)
	}
	if w := postJSON(f, "/api/me/network/certificates/job-bob/download", ``, bob); w.Code != http.StatusOK {
		t.Errorf("Bob's own fetch after Alice's try: %d", w.Code)
	}
}
