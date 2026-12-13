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
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/doors"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/profile"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// Profile's routes (geekdojo/geekdojo-brain#319): the real profile.Reader,
// profile.Changes, accounts.Requests, Acks and kind table over fake
// accounts and a runner that records each submission's spec, with a
// sign-in installed so a fresh change can be prepared.

const (
	meAlice = "sub-alice-6d2e"
	meBob   = "sub-bob-0c4a"
)

// meUsers is every account's person and credentials.
type meUsers struct {
	mu      sync.Mutex
	people  map[string]accounts.Person
	creds   map[string][]accounts.Credential
	readErr error
	listErr error
}

func (u *meUsers) Read(_ context.Context, sub string) (accounts.Person, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.readErr != nil {
		return accounts.Person{}, u.readErr
	}
	return u.people[sub], nil
}

func (u *meUsers) CredentialList(_ context.Context, sub string) ([]accounts.Credential, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.listErr != nil {
		return nil, u.listErr
	}
	return append([]accounts.Credential(nil), u.creds[sub]...), nil
}

// Credentials is the types sub holds: what turning on "require a second
// step" checks.
func (u *meUsers) Credentials(ctx context.Context, sub string) ([]string, error) {
	cs, err := u.CredentialList(ctx, sub)
	var out []string
	for _, c := range cs {
		out = append(out, c.Type)
	}
	return out, err
}

// meHistory is the stored events, or a read that fails.
type meHistory struct{ err error }

func (h meHistory) ForUser(_ context.Context, sub string, _ []string, _ int) ([]events.UserEvent, error) {
	if h.err != nil {
		return nil, h.err
	}
	// "-_8B" is a-pk's raw WebAuthn id, base64url; its credentialData holds
	// it as "+/8B".
	return []events.UserEvent{{Type: "UPDATE_CREDENTIAL", ClientID: flows.ConsoleClient, UserID: sub, PublicKeyCredentialID: "-_8B", Time: time.UnixMilli(10)},
		{Type: "LOGIN", ClientID: flows.ConsoleClient, UserID: sub, PublicKeyCredentialID: "-_8B", WebAuthnSignIn: true, Time: time.UnixMilli(20)}}, nil
}

// specRunner records each submission: its kind, its submitter and its spec.
type specRunner struct {
	mu   sync.Mutex
	subs []submission
}

type submission struct {
	kind, by string
	spec     map[string]any
}

func (r *specRunner) SubmitFor(_ context.Context, by authz.Submitter, kind string, spec any, prepare func(string) error) (*jobs.Job, error) {
	if prepare != nil {
		if err := prepare("job-1"); err != nil {
			return nil, err
		}
	}
	b, _ := json.Marshal(spec)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.subs = append(r.subs, submission{kind: kind, by: by.CreatedBy(), spec: m})
	return &jobs.Job{ID: "job-1", Kind: kind}, nil
}

func (r *specRunner) all() []submission {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]submission(nil), r.subs...)
}

// meRig is Profile's routes over the fixture.
type meRig struct {
	f       *apiFixture
	users   *meUsers
	runner  *specRunner
	held    *accounts.Held
	profLog *logkittest.Recorder
}

func meCred(id, typ string) accounts.Credential {
	return accounts.Credential{ID: id, Type: typ, UserLabel: "label-" + id, CreatedDate: 5}
}

// profileRoute is the rig over history. Alice holds a password, an
// authenticator app, a passkey and recovery codes; Bob an authenticator
// app.
func profileRoute(t *testing.T, history meHistory) *meRig {
	t.Helper()
	f := newAPIFixture(t)
	table, err := doors.New("ci")
	if err != nil {
		t.Fatal(err)
	}
	actions := map[string]auth.Action{}
	for _, k := range accounts.FreshKinds {
		actions[k] = noopAction{}
	}
	si, err := auth.NewSignIn(auth.SignInDeps{Door: table.Home, Host: "ci.local", ClientID: flows.ConsoleClient, Realm: "rasputin",
		Exchanger: unusedExchange{}, Verifier: unusedTokens{}, Ender: unusedEnder{}, Ready: readyNow{}, Sessions: f.sessions,
		Cookies: auth.ConsoleCookies(), Landing: auth.ConsoleLanding(),
		Console: &auth.ConsoleCallback{FirstRun: f.authSvc, Claimer: unusedClaimer{}, Claims: f.sessions, Observer: unusedObserver{},
			FirstAdmins: unusedFirstAdmins{}, FirstAdmin: unusedGive{}},
		Setup: &fakeSetup{}, CodesSetup: &fakeCodes{}, RequireMFA: unusedRequire{},
		Actions: actions, Clock: syncedClock{}, Now: time.Now, Rand: rand.Reader, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	f.authSvc.SetSignIn(si)
	users := &meUsers{
		people: map[string]accounts.Person{
			meAlice: {Username: "alice-name", DisplayName: "Alice A", Email: "alice@example.invalid"},
			meBob:   {Username: "bob-name-8e1f", DisplayName: "Bob B", Email: "bob-8e1f@example.invalid", RequireMFA: true},
		},
		creds: map[string][]accounts.Credential{
			meAlice: {meCred("a-pw", "password"), meCred("a-otp", "otp"), {ID: "a-pk", Type: "webauthn-passwordless", UserLabel: "label-a-pk", CreatedDate: 5,
				CredentialData: `{"credentialId":"+/8B"}`},
				{ID: "a-codes", Type: "recovery-authn-codes", CredentialData: `{"remaining":4,"total":12}`}},
			meBob: {meCred("b-otp", "otp")},
		},
	}
	kp, err := authz.NewKindPolicy(noAppFacts{})
	if err != nil {
		t.Fatal(err)
	}
	runner, held := &specRunner{}, accounts.NewHeld()
	acks, err := accounts.NewAcks(accounts.AcksDeps{Facts: targetFacts{}, Apps: accounts.NoAppSignIns{}})
	if err != nil {
		t.Fatal(err)
	}
	rq, err := accounts.NewRequests(accounts.RequestsDeps{Authorizer: kp, Runner: runner, Held: held, Facts: targetFacts{},
		Credentials: users, Clock: syncedClock{}, Acks: acks, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	plog, prec := logkittest.New()
	reader, err := profile.New(profile.Deps{Accounts: users, Credentials: users, History: history,
		DoorOf:   func(c string) (flows.Door, bool) { return flows.DoorHome, c == flows.ConsoleClient },
		Sessions: f.sessions, Clock: syncedClock{}, Log: plog})
	if err != nil {
		t.Fatal(err)
	}
	changes, err := profile.NewChanges(profile.ChangesDeps{Requests: rq, Credentials: users})
	if err != nil {
		t.Fatal(err)
	}
	f.srv.SetProfile(reader, changes)
	return &meRig{f: f, users: users, runner: runner, held: held, profLog: prec}
}

func (r *meRig) do(method, path, body string, cookie *http.Cookie) *httptest.ResponseRecorder {
	var req *http.Request
	if body == "" {
		req = httptest.NewRequest(method, path, nil)
	} else {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	r.f.handler.ServeHTTP(w, req)
	return w
}

// allLogText is every record the api and the reader wrote, as text.
func (r *meRig) allLogText() string {
	var b strings.Builder
	r.f.logs.mu.Lock()
	for _, rec := range r.f.logs.recs {
		b.WriteString(rec.Message + fmt.Sprint(attrs(rec)) + "\n")
	}
	r.f.logs.mu.Unlock()
	b.WriteString(r.profLog.Text())
	return b.String()
}

// noFresh asserts w set no pending cookie: no fresh sign-in was prepared.
func noFresh(t *testing.T, what string, w *httptest.ResponseRecorder) {
	t.Helper()
	if pendingOf(w) != nil {
		t.Errorf("%s: a fresh sign-in was prepared", what)
	}
}

// TC-319-01 (and probe GET /api/me): Alice's GET /api/me, with a query or a
// body naming Bob, answers her own account and nothing of his.
func TestProfile_TC319_01_Account(t *testing.T) { probeProfileAccountIDOR(t) }

func probeProfileAccountIDOR(t *testing.T) {
	r := profileRoute(t, meHistory{})
	alice := r.f.authenticateAs(t, meAlice, "alice-name")
	r.f.authenticateAs(t, meBob, "bob-name-8e1f")
	for _, path := range []string{"/api/me", "/api/me?sub=" + meBob + "&accountId=" + meBob} {
		w := r.do(http.MethodGet, path, `{"accountId":"`+meBob+`"}`, alice)
		var got profile.Account
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
		want := profile.Account{Name: "alice-name", DisplayName: "Alice A", Email: "alice@example.invalid", ClockSet: true, Browsers: 1}
		if got != want {
			t.Errorf("%s: %+v, want %+v", path, got, want)
		}
		for _, bob := range []string{meBob, "bob-name-8e1f", "Bob B", "bob-8e1f@example.invalid"} {
			if strings.Contains(w.Body.String(), bob) {
				t.Errorf("%s: Alice's answer holds %q", path, bob)
			}
		}
	}
	if w := r.do(http.MethodGet, "/api/me", "", nil); w.Code != http.StatusUnauthorized {
		t.Errorf("no session: %d", w.Code)
	}
}

// TC-319-02 (and probe GET /api/me/credentials): the list's kinds, where
// and used from the history, the codes' counts, and no credential data at
// any depth; nothing of Bob's.
func TestProfile_TC319_02_Credentials(t *testing.T) { probeProfileCredentialsIDOR(t) }

func probeProfileCredentialsIDOR(t *testing.T) {
	r := profileRoute(t, meHistory{})
	r.users.creds[meAlice] = append(r.users.creds[meAlice], meCred("a-sk", "webauthn"), meCred("a-odd", "kerberos"))
	alice := r.f.authenticateAs(t, meAlice, "alice-name")
	w := r.do(http.MethodGet, "/api/me/credentials?accountId="+meBob, "", alice)
	var got []map[string]any
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	var kinds []string
	for _, c := range got {
		kinds = append(kinds, c["kind"].(string))
	}
	if strings.Join(kinds, ",") != "password,authenticator_app,passkey,recovery_codes,security_key" {
		t.Errorf("kinds %v", kinds)
	}
	pk := got[2]
	if pk["id"] != "a-pk" || pk["where"] != "home" || pk["usedAt"] != float64(20) || pk["label"] != "label-a-pk" || pk["removable"] != true {
		t.Errorf("the passkey: %v", pk)
	}
	if got[4]["where"] != "unknown" {
		t.Errorf("the unregistered security key: %v", got[4])
	}
	if got[3]["remaining"] != float64(4) || got[3]["total"] != float64(12) {
		t.Errorf("the codes: %v", got[3])
	}
	if _, ok := got[0]["where"]; ok {
		t.Errorf("the password has a where: %v", got[0])
	}
	if strings.Contains(w.Body.String(), "credentialData") || strings.Contains(w.Body.String(), "+/8B") ||
		strings.Contains(w.Body.String(), "-_8B") || strings.Contains(w.Body.String(), "b-otp") {
		t.Errorf("the body holds credential data or Bob's: %s", w.Body.String())
	}
}

// TC-319-06: the events read fails: 200 with where and usedAt absent,
// never "unknown", and one WARN with its event and kind, naming no label,
// email or credential id.
func TestProfile_TC319_06_HistoryUnread(t *testing.T) {
	r := profileRoute(t, meHistory{err: errors.New("events: read a person's events: unreachable")})
	alice := r.f.authenticateAs(t, meAlice, "alice-name")
	w := r.do(http.MethodGet, "/api/me/credentials", "", alice)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), `"where"`) || strings.Contains(w.Body.String(), `"usedAt"`) {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	n := 0
	for _, rec := range r.profLog.Records() {
		if v, _ := logkittest.Attr(rec, "event"); v == "profile.history_unread" {
			n++
			if k, _ := logkittest.Attr(rec, "kind"); k == "" || rec.Level != slog.LevelWarn {
				t.Errorf("the record: %v %v", rec.Level, k)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d history_unread records, want 1", n)
	}
	text := r.allLogText()
	for _, s := range []string{"label-", "alice@example.invalid", "a-pk", "a-otp"} {
		if strings.Contains(text, s) {
			t.Errorf("a record holds %q", s)
		}
	}
}

// TC-319-07: a failed account or credential read answers 503
// identity_not_ready with the sentence and a correlation id, and one WARN
// carrying it, the route and a fixed cause; the upstream text is absent.
func TestProfile_TC319_07_IdentityUnread(t *testing.T) {
	const upstream = "GET /admin/realms/rasputin/users/sub-alice-6d2e: UPSTREAM-TEXT"
	for _, c := range []struct {
		name, path, cause string
		set               func(*meUsers)
	}{
		{"account on /api/me", "/api/me", "account", func(u *meUsers) { u.readErr = errors.New(upstream) }},
		{"account on credentials", "/api/me/credentials", "account", func(u *meUsers) { u.readErr = errors.New(upstream) }},
		{"credentials", "/api/me/credentials", "credentials", func(u *meUsers) { u.listErr = errors.New(upstream) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := profileRoute(t, meHistory{})
			alice := r.f.authenticateAs(t, meAlice, "alice-name")
			c.set(r.users)
			before := len(r.f.records(slog.LevelWarn, "api: request refused"))
			w := r.do(http.MethodGet, c.path, "", alice)
			e := coded(t, w)
			if w.Code != http.StatusServiceUnavailable || e.Code != codeIdentityNotReady ||
				e.Error != "Your account can't be read right now. Try again in a moment." || e.CorrelationID == "" {
				t.Fatalf("%d %+v", w.Code, e)
			}
			if strings.Contains(w.Body.String(), "UPSTREAM") {
				t.Error("the body holds the upstream text")
			}
			recs := r.f.records(slog.LevelWarn, "api: request refused")[before:]
			if len(recs) != 1 {
				t.Fatalf("%d records, want 1", len(recs))
			}
			if a := attrs(recs[0]); a["correlation_id"] != e.CorrelationID || a["route"] != "GET "+c.path || a["cause"] != c.cause {
				t.Errorf("record %v", a)
			}
		})
	}
}

// TC-319-09: PATCH and DELETE with Bob's credential id, and with one that
// doesn't exist, all answer the same 403; nothing is submitted, no token
// issued, no fresh sign-in prepared, Bob's credential unchanged; one WARN
// each, with its event, sub and route, never the id.
func TestProfile_TC319_09_NotYourCredential(t *testing.T) {
	r := profileRoute(t, meHistory{})
	alice := r.f.authenticateAs(t, meAlice, "alice-name")
	for _, id := range []string{"b-otp", "no-such-cred-77"} {
		for _, c := range []struct{ method, body string }{
			{http.MethodPatch, `{"label":"Phone"}`},
			{http.MethodDelete, ``},
		} {
			what := c.method + " " + id
			before := len(r.f.records(slog.LevelWarn, "api: request refused"))
			w := r.do(c.method, "/api/me/credentials/"+id, c.body, alice)
			e := coded(t, w)
			if w.Code != http.StatusForbidden || e.Code != "not_your_credential" ||
				e.Error != "That sign-in method isn't on your account. Reload the page to see your sign-in methods." {
				t.Errorf("%s: %d %+v", what, w.Code, e)
			}
			if strings.Contains(w.Body.String(), "stateToken") {
				t.Errorf("%s: a token was issued", what)
			}
			noFresh(t, what, w)
			recs := r.f.records(slog.LevelWarn, "api: request refused")[before:]
			if len(recs) != 1 {
				t.Fatalf("%s: %d records, want 1", what, len(recs))
			}
			a := attrs(recs[0])
			if a["event"] != "profile.credential_refused" || a["sub"] != meAlice || a["route"] != c.method+" /api/me/credentials/{id}" {
				t.Errorf("%s: record %v", what, a)
			}
		}
	}
	if subs := r.runner.all(); len(subs) != 0 {
		t.Errorf("submitted %v", subs)
	}
	if got := r.users.creds[meBob]; len(got) != 1 || got[0].UserLabel != "label-b-otp" {
		t.Errorf("Bob's credentials changed: %v", got)
	}
	text := r.allLogText()
	for _, id := range []string{"b-otp", "no-such-cred-77"} {
		if strings.Contains(text, id) {
			t.Errorf("a record names %q", id)
		}
	}
}

// TC-319-11: each mutation refuses malformed JSON, an unknown field
// (accountId, keepSid and return among them) and a body over the limit with
// 400 invalid_request and its own sentence; the record's cause is fixed and
// never the body.
func TestProfile_TC319_11_StrictInput(t *testing.T) {
	r := profileRoute(t, meHistory{})
	alice := r.f.authenticateAs(t, meAlice, "alice-name")
	const sentinel = "SENTINEL-319-11"
	big := strings.Repeat("x", 3<<10)
	routes := []struct{ method, path, msg, good string }{
		{http.MethodPatch, "/api/me", msgInvalidDisplayName, `"displayName":"x"`},
		{http.MethodPatch, "/api/me/credentials/a-otp", msgInvalidLabel, `"label":"x"`},
		{http.MethodDelete, "/api/me/credentials/a-otp", msgInvalidRemove, `"stateToken":"x"`},
		{http.MethodPut, "/api/me/require-mfa", msgInvalidRequireMFA, `"on":true`},
		{http.MethodPost, "/api/me/sessions/end-others", msgInvalidEndOthers, ``},
	}
	for _, rt := range routes {
		join := func(extra string) string {
			if rt.good == "" {
				return "{" + extra + "}"
			}
			return "{" + rt.good + "," + extra + "}"
		}
		for _, c := range []struct{ name, body string }{
			{"malformed", `{"` + sentinel},
			{"accountId", join(`"accountId":"` + sentinel + `"`)},
			{"keepSid", join(`"keepSid":"` + sentinel + `"`)},
			{"return", join(`"return":"/` + sentinel + `"`)},
			{"trailing", join(``)[:len(join(``))-1] + `}{"x":"` + sentinel + `"}`},
			{"too large", join(`"pad":"` + big + sentinel + `"`)},
		} {
			if c.name == "trailing" && rt.good == "" {
				c.body = `{}{"x":"` + sentinel + `"}`
			}
			what := rt.method + " " + rt.path + " " + c.name
			w := r.do(rt.method, rt.path, c.body, alice)
			e := coded(t, w)
			if w.Code != http.StatusBadRequest || e.Code != codeInvalidRequest || e.Error != rt.msg {
				t.Errorf("%s: %d %+v", what, w.Code, e)
			}
			if strings.Contains(w.Body.String(), sentinel) {
				t.Errorf("%s: the body echoes the request", what)
			}
		}
	}
	if subs := r.runner.all(); len(subs) != 0 {
		t.Errorf("submitted %v", subs)
	}
	if strings.Contains(r.allLogText(), sentinel) {
		t.Error("a record holds the body")
	}
	if n := len(r.f.logs.withAttr("cause", "body_too_large")); n != len(routes) {
		t.Errorf("%d body_too_large records, want %d", n, len(routes))
	}
}

// TC-319-12 (and probe PATCH /api/me): EDIT NAME submits set_display_name
// for Alice, the name held beside the spec, never in it; a body naming Bob
// is refused; a bad name answers 400 with the sentence.
func TestProfile_TC319_12_EditName(t *testing.T) { probeProfileNameIDOR(t) }

func probeProfileNameIDOR(t *testing.T) {
	r := profileRoute(t, meHistory{})
	alice := r.f.authenticateAs(t, meAlice, "alice-name")
	w := r.do(http.MethodPatch, "/api/me", `{"displayName":"Maya R"}`, alice)
	if w.Code != http.StatusAccepted || strings.TrimSpace(w.Body.String()) != `{"job":"job-1"}` {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	subs := r.runner.all()
	if len(subs) != 1 || subs[0].kind != accounts.KindSetDisplayName || subs[0].by != meAlice || len(subs[0].spec) != 1 ||
		subs[0].spec["accountId"] != meAlice {
		t.Fatalf("submitted %+v", subs)
	}
	v, ok := r.held.Take("job-1")
	if !ok || string(v.Reveal()) != "Maya R" {
		t.Errorf("held %v %q", ok, v.Reveal())
	}
	for _, bad := range []string{`""`, `"` + strings.Repeat("n", 256) + `"`, `"a\u0007b"`} {
		w := r.do(http.MethodPatch, "/api/me", `{"displayName":`+bad+`}`, alice)
		if e := coded(t, w); w.Code != http.StatusBadRequest || e.Error != msgInvalidDisplayName {
			t.Errorf("%s: %d %+v", bad, w.Code, e)
		}
	}
	if w := r.do(http.MethodPatch, "/api/me", `{"displayName":"x","accountId":"`+meBob+`"}`, alice); w.Code != http.StatusBadRequest {
		t.Errorf("naming Bob: %d", w.Code)
	}
	if n := len(r.runner.all()); n != 1 {
		t.Errorf("%d submissions, want the one", n)
	}
}

// TC-319-13 (and probe PATCH /api/me/credentials/{id}): RENAME of Alice's
// own credential submits rename_credential by Alice with spec {accountId,
// credentialId}; the label is in neither the spec nor any record. Bob's id
// is refused (TC-319-09).
func TestProfile_TC319_13_Rename(t *testing.T) { probeProfileRenameIDOR(t) }

func probeProfileRenameIDOR(t *testing.T) {
	r := profileRoute(t, meHistory{})
	alice := r.f.authenticateAs(t, meAlice, "alice-name")
	const label = "LABEL-319-13"
	w := r.do(http.MethodPatch, "/api/me/credentials/a-pk", `{"label":"`+label+`"}`, alice)
	if w.Code != http.StatusAccepted {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	subs := r.runner.all()
	if len(subs) != 1 || subs[0].kind != accounts.KindRenameCredential || subs[0].by != meAlice ||
		subs[0].spec["accountId"] != meAlice || subs[0].spec["credentialId"] != "a-pk" || len(subs[0].spec) != 2 {
		t.Fatalf("submitted %+v", subs)
	}
	if v, ok := r.held.Take("job-1"); !ok || string(v.Reveal()) != label {
		t.Error("the label is not held")
	}
	if strings.Contains(fmt.Sprint(subs[0].spec), label) || strings.Contains(r.allLogText(), label) {
		t.Error("the label is in the spec or a record")
	}
	if w := r.do(http.MethodPatch, "/api/me/credentials/b-otp", `{"label":"x"}`, alice); w.Code != http.StatusForbidden {
		t.Errorf("Bob's credential: %d", w.Code)
	}
}

// TC-319-14 (and probe DELETE /api/me/credentials/{id}): REMOVE answers 409
// confirm_needed with its sentence and a token, then, with the token, 200
// {next}; nothing is submitted at either step. Bob's id is refused.
func TestProfile_TC319_14_Remove(t *testing.T) { probeProfileRemoveIDOR(t) }

func probeProfileRemoveIDOR(t *testing.T) {
	r := profileRoute(t, meHistory{})
	alice := r.f.authenticateAs(t, meAlice, "alice-name")
	w := r.do(http.MethodDelete, "/api/me/credentials/a-otp", "", alice)
	var ack confirmNeededBody
	if w.Code != http.StatusConflict || json.Unmarshal(w.Body.Bytes(), &ack) != nil || ack.Code != "confirm_needed" ||
		ack.Error != "This sign-in method will be removed. You'll sign in again first, and it's removed when you do." || ack.StateToken == "" {
		t.Fatalf("no token: %d %s", w.Code, w.Body.String())
	}
	noFresh(t, "no token", w)
	w = r.do(http.MethodDelete, "/api/me/credentials/a-otp", `{"stateToken":"`+ack.StateToken+`"}`, alice)
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"next":"/api/auth/signin?action=accounts.remove_credential"}` ||
		pendingOf(w) == nil {
		t.Fatalf("with the token: %d %s", w.Code, w.Body.String())
	}
	// The token is Alice's for a-otp: sent for her passkey it confirms again.
	if w := r.do(http.MethodDelete, "/api/me/credentials/a-pk", `{"stateToken":"`+ack.StateToken+`"}`, alice); w.Code != http.StatusConflict {
		t.Errorf("a-otp's token for a-pk: %d", w.Code)
	}
	if w := r.do(http.MethodDelete, "/api/me/credentials/b-otp", `{"stateToken":"`+ack.StateToken+`"}`, alice); w.Code != http.StatusForbidden {
		t.Errorf("Bob's credential: %d", w.Code)
	}
	if subs := r.runner.all(); len(subs) != 0 {
		t.Errorf("submitted %v", subs)
	}
}

// TC-319-16 (and probe PUT /api/me/require-mfa): on:true while missing a
// second step answers 409 setup_needed with its methods; with the
// requirement met on:true answers {next}, and so does on:false; nothing is
// submitted. A body naming Bob is refused.
func TestProfile_TC319_16_RequireMFA(t *testing.T) { probeProfileRequireMFAIDOR(t) }

func probeProfileRequireMFAIDOR(t *testing.T) {
	r := profileRoute(t, meHistory{})
	alice := r.f.authenticateAs(t, meAlice, "alice-name")
	keep := r.users.creds[meAlice]
	r.users.creds[meAlice] = []accounts.Credential{meCred("a-pw", "password")}
	w := r.do(http.MethodPut, "/api/me/require-mfa", `{"on":true}`, alice)
	var setup setupNeededBody
	if w.Code != http.StatusConflict || json.Unmarshal(w.Body.Bytes(), &setup) != nil || setup.Code != codeSetupNeeded ||
		setup.Error == "" || len(setup.Methods) == 0 {
		t.Fatalf("missing a second step: %d %s", w.Code, w.Body.String())
	}
	r.users.creds[meAlice] = keep
	for _, on := range []string{"true", "false"} {
		w := r.do(http.MethodPut, "/api/me/require-mfa", `{"on":`+on+`}`, alice)
		if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"next":"/api/auth/signin?action=accounts.set_require_mfa"}` {
			t.Errorf("on:%s: %d %s", on, w.Code, w.Body.String())
		}
	}
	if w := r.do(http.MethodPut, "/api/me/require-mfa", `{"on":true,"accountId":"`+meBob+`"}`, alice); w.Code != http.StatusBadRequest {
		t.Errorf("naming Bob: %d", w.Code)
	}
	if subs := r.runner.all(); len(subs) != 0 {
		t.Errorf("submitted %v", subs)
	}
}

// TC-319-17 (and probe POST /api/me/sessions/end-others): SIGN OUT
// EVERYWHERE ELSE submits sign_out for Alice keeping her own identity
// session; keepSid or an account in the body answers 400.
func TestProfile_TC319_17_EndOthers(t *testing.T) { probeProfileEndOthersIDOR(t) }

func probeProfileEndOthersIDOR(t *testing.T) {
	r := profileRoute(t, meHistory{})
	alice := r.f.authenticateAs(t, meAlice, "alice-name")
	for _, body := range []string{``, `{}`} {
		if w := r.do(http.MethodPost, "/api/me/sessions/end-others", body, alice); w.Code != http.StatusAccepted {
			t.Errorf("%q: %d %s", body, w.Code, w.Body.String())
		}
	}
	subs := r.runner.all()
	if len(subs) != 2 {
		t.Fatalf("submitted %+v", subs)
	}
	for _, s := range subs {
		if s.kind != accounts.KindSignOut || s.by != meAlice || s.spec["accountId"] != meAlice || s.spec["keepSid"] != "sid-"+meAlice {
			t.Errorf("submitted %+v", s)
		}
	}
	for _, body := range []string{`{"keepSid":"other"}`, `{"accountId":"` + meBob + `"}`} {
		if w := r.do(http.MethodPost, "/api/me/sessions/end-others", body, alice); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", body, w.Code)
		}
	}
	if n := len(r.runner.all()); n != 2 {
		t.Errorf("%d submissions after the refusals", n)
	}
}

// Unwired, every Profile route answers 503 identity_not_ready.
func TestProfile_Unwired(t *testing.T) {
	f := newAPIFixture(t)
	alice := f.authenticateAs(t, meAlice, "alice-name")
	for _, c := range []struct{ method, path string }{
		{http.MethodGet, "/api/me"}, {http.MethodGet, "/api/me/credentials"}, {http.MethodPatch, "/api/me"},
		{http.MethodPatch, "/api/me/credentials/x"}, {http.MethodDelete, "/api/me/credentials/x"},
		{http.MethodPut, "/api/me/require-mfa"}, {http.MethodPost, "/api/me/sessions/end-others"},
	} {
		w := f.do(t, c.method, c.path, "{}", alice)
		if e := coded(t, w); w.Code != http.StatusServiceUnavailable || e.Code != codeIdentityNotReady {
			t.Errorf("%s %s: %d %+v", c.method, c.path, w.Code, e)
		}
	}
}
