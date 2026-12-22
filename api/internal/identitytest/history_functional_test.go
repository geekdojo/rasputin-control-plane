package identitytest

// LC-4 (geekdojo/geekdojo-brain#323; lifecycle.md §5.4, AR §4.3;
// TC-323-32 to TC-323-35 and TC-323-57): the session-event audit history
// against the pinned identity service, on the sign-in rules' rig. A drain of
// its own, with the real history.Sink, the real ring of the api's writes and
// the real audit Recorder over a temporary rasputin.db, reads what each flow
// stored: two passes, a restart (a new drain, Recorder and ring over the same
// database and marks), and a third pass. Every wait is on a fact (the drain's
// own pass, WaitPass), bounded only by the test's context.
//
// The api's writes go through notedAdmin, this test's stand-in for main's
// dirtyAdmin decorator (which a test package cannot import): the same
// Begin-before-the-call, end-after rule, over the same history.Writes.
//
// It skips without RASPUTIN_IDENTITY_HOME or RASPUTIN_IDENTITY_THEME and
// fails instead under RASPUTIN_IDENTITY_FUNCTIONAL=required, as CI's backend
// job sets it.

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"html"
	"log/slog"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/history"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/profile"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// notedAdmin notes each write in the ring before it is sent and ends it
// after, as main's dirtyAdmin does.
type notedAdmin struct {
	inner  idclient.AdminCaller
	writes *history.Writes
}

func (a notedAdmin) Admin(ctx context.Context, token secret.Value, method, path string, in, out any) (idclient.Response, error) {
	if method == http.MethodGet {
		return a.inner.Admin(ctx, token, method, path, in, out)
	}
	end := a.writes.Begin(ctx, path)
	resp, err := a.inner.Admin(ctx, token, method, path, in, out)
	end(err == nil)
	return resp, err
}

// consoleHistory is the console rig's auth service's audit recorder: it
// forwards each record to the Recorder a case points it at (to), and takes
// and keeps nothing until then, so a case without a history records nowhere.
type consoleHistory struct {
	mu  sync.Mutex
	rec auth.Recorder
}

// to points h at rec.
func (h *consoleHistory) to(rec auth.Recorder) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.rec = rec
}

func (h *consoleHistory) Record(ctx context.Context, r audit.Record) error {
	h.mu.Lock()
	rec := h.rec
	h.mu.Unlock()
	if rec == nil {
		return nil
	}
	return rec.Record(ctx, r)
}

// historyLog is one life of the history's drain: its Recorder over the
// database, its ring, and its drain over the shared marks.
type historyLog struct {
	st      *audit.Store
	rec     *audit.Recorder
	writes  *history.Writes
	drainer *events.Drainer
	session *idclient.Session
	cancel  context.CancelFunc
	done    chan struct{}
}

// lc4 is the case's state: the rig, the database path, the shared marks and
// a read handle on the database.
type lc4 struct {
	r     *rulesRig
	path  string
	marks *doorMarks
	db    *sql.DB
	life  *historyLog
	// client is the api's identity client, over which each life's noted
	// session sends.
	client *idclient.Client
	// submitter is the account that started TC-323-33's Job.
	submitter string
}

// start begins a life of the history over the database and marks; with
// record false, the drain has no record sink, as the previous release's.
func (h *lc4) start(t *testing.T, record bool) *historyLog {
	t.Helper()
	log := slog.New(slog.DiscardHandler)
	st, err := audit.OpenStore(t.Context(), h.path, time.Now, log)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := audit.NewRecorder(audit.RecorderDeps{Store: st, Now: time.Now, Log: log,
		Tailnet: func() []netip.Prefix { return nil }, Caps: audit.DefaultCaps})
	if err != nil {
		t.Fatal(err)
	}
	l := &historyLog{st: st, rec: rec, writes: history.NewWrites(time.Now, history.DefaultSize), done: make(chan struct{})}
	if l.session, err = idclient.NewSession(idclient.SessionConfig{Login: h.client, Admin: notedAdmin{inner: h.client, writes: l.writes},
		Realm: baselineRealm, ClientID: baselineAdminClient, Log: log}); err != nil {
		t.Fatal(err)
	}
	deps := events.Deps{Admin: l.session, Marks: h.marks, Signal: events.NewSignal(time.Now), Realm: baselineRealm, Log: log}
	if record {
		sink, err := history.NewSink(history.SinkDeps{Recorder: rec, Writes: l.writes})
		if err != nil {
			t.Fatal(err)
		}
		deps.Record = sink
	}
	if l.drainer, err = events.New(deps); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	l.cancel = cancel
	go func() { l.drainer.Run(ctx); close(l.done) }()
	return l
}

func (l *historyLog) stop() {
	l.cancel()
	<-l.done
	_ = l.st.Close()
}

// pass runs one pass of the life's drain and waits for it, failing if it
// left the history behind.
func (l *historyLog) pass(t *testing.T) {
	t.Helper()
	n := l.drainer.Pass()
	l.drainer.MarkDirty()
	if err := l.drainer.WaitPass(t.Context(), n+1); err != nil {
		t.Fatalf("the history's pass %d did not end: %v", n+1, err)
	}
	if behind, _ := l.drainer.Behind(t.Context()); behind {
		t.Fatal("the history's pass left it behind")
	}
}

// lc4Fixture is one flow's account: its id, its name, what it was given, and
// the class its flow records once.
type lc4Fixture struct {
	account
	email, first, last string
	class              audit.Class
	// kind is the credential-added record's method kind, when the flow
	// adds a sign-in method.
	kind string
}

// storedRaw is the account's stored user events as the service answers
// them, every field kept.
func (h *lc4) storedRaw(t *testing.T, id string) []map[string]any {
	t.Helper()
	q := url.Values{"user": {id}, "max": {"1000"}}
	_, out := h.r.admin(t).must(http.StatusOK, http.MethodGet, "/events?"+q.Encode(), nil)
	var evs []map[string]any
	if err := json.Unmarshal(out, &evs); err != nil {
		t.Fatal(err)
	}
	return evs
}

// rows is the number of records with id.
func (h *lc4) rows(t *testing.T, id string) int {
	t.Helper()
	var n int
	if err := h.db.QueryRow(`SELECT count(*) FROM audit_records WHERE id = ?`, id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// classes is the account's user-event records by class, and their detail
// kinds.
func (h *lc4) classes(t *testing.T, id string) (map[string]int, []string, int) {
	t.Helper()
	rs, err := h.db.Query(`SELECT class, detail FROM audit_records WHERE id LIKE 'kc:user:%' AND subject = ?`, id)
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	out, total := map[string]int{}, 0
	var kinds []string
	for rs.Next() {
		var c, d string
		if err := rs.Scan(&c, &d); err != nil {
			t.Fatal(err)
		}
		out[c]++
		total++
		if c == string(audit.ClassMethodAdded) {
			var sd audit.SignInDetail
			_ = json.Unmarshal([]byte(d), &sd)
			kinds = append(kinds, sd.CredentialType)
		}
	}
	if err := rs.Err(); err != nil {
		t.Fatal(err)
	}
	return out, kinds, total
}

// checkFixtures is TC-323-32's (a) and (b) for each fixture: every stored
// event of a mapped type has exactly one record, the account's records are
// exactly those, and the flow's class is there once.
func (h *lc4) checkFixtures(t *testing.T, when string, fs []lc4Fixture) {
	t.Helper()
	for _, f := range fs {
		mapped := 0
		for _, e := range h.storedRaw(t, f.id) {
			typ, _ := e["type"].(string)
			id, _ := e["id"].(string)
			if !history.Mapped(typ) {
				continue
			}
			mapped++
			if n := h.rows(t, "kc:user:"+id); n != 1 {
				t.Errorf("%s: %s's stored %s has %d records, want 1", when, f.name, typ, n)
			}
		}
		got, kinds, total := h.classes(t, f.id)
		if total != mapped {
			t.Errorf("%s: %s has %d records for %d stored events of a recorded type (%v)", when, f.name, total, mapped, got)
		}
		if got[string(f.class)] != 1 {
			t.Errorf("%s: %s holds %d %s records, want 1 (%v)", when, f.name, got[string(f.class)], f.class, got)
		}
		if f.kind != "" && !slices.Contains(kinds, f.kind) {
			t.Errorf("%s: %s's credential-added kinds %v, want %s", when, f.name, kinds, f.kind)
		}
	}
}

// snapshot is every record's id, for "nothing changes after the restart".
func (h *lc4) snapshot(t *testing.T, ids []string) map[string]int {
	t.Helper()
	out := map[string]int{}
	for _, id := range ids {
		out[id] = 0
	}
	rs, err := h.db.Query(`SELECT subject, count(*) FROM audit_records GROUP BY subject`)
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	for rs.Next() {
		var s string
		var n int
		if err := rs.Scan(&s, &n); err != nil {
			t.Fatal(err)
		}
		if _, ok := out[s]; ok {
			out[s] = n
		}
	}
	return out
}

func uuid4(t *testing.T) string {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	b[6], b[8] = (b[6]&0x0f)|0x40, (b[8]&0x3f)|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func TestHistory_AgainstPinnedKeycloak(t *testing.T) {
	p := NewPackage(func() (Config, error) {
		c, err := ConfigFromEnv()
		c.DoorMode = true
		return c, err
	})
	if !p.RequireTheme(t) {
		return
	}
	env := p.Env(t)
	if env == nil {
		return
	}
	t.Cleanup(func() {
		if err := env.Close(context.Background()); err != nil {
			t.Errorf("identitytest: teardown proof failed: %v", err)
		}
	})
	importBaseline(t, env)
	r := newRulesRig(t, env)
	r.setUpRules(t)
	r.browser = func(t *testing.T) context.Context {
		ctx, _ := p.Browser(t)
		return ctx
	}
	leaf, err := env.CA().MintLeafToDisk(t.TempDir(), tlsca.LeafSpec{Usage: tlsca.UsageClient, CommonName: "rasputin-api"})
	if err != nil {
		t.Fatal(err)
	}
	h := &lc4{r: r, path: filepath.Join(t.TempDir(), "rasputin.db"), marks: &doorMarks{m: map[string]string{}},
		client: productionClient(t, env, leaf)}

	// TC-323-35 first: the previous release's drain stores its marks over
	// what is stored now, before any flow runs.
	prev := h.start(t, false)
	prev.pass(t)
	prev.stop()
	marked := map[string]string{events.UserMarkKey: h.marks.m[events.UserMarkKey], events.AdminMarkKey: h.marks.m[events.AdminMarkKey]}
	if marked[events.UserMarkKey] == "" || marked[events.AdminMarkKey] == "" {
		t.Fatalf("the previous release's pass stored no marks: %v", marked)
	}
	if h.db, err = sql.Open("sqlite", h.path); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.db.Close() })
	before := h.allIDs(t)

	fs := h.flows(t)
	h.life = h.start(t, true)
	jobID, direct, target := h.adminWrites(t)
	imported, importJob := h.partialImport(t)

	ids := []string{}
	for _, f := range fs {
		ids = append(ids, f.id)
	}
	ids = append(ids, direct, target)
	ids = append(ids, imported...)
	var snap map[string]int
	for i := 1; i <= 2; i++ {
		h.life.pass(t)
		when := fmt.Sprintf("after pass %d", i)
		t.Run(fmt.Sprintf("TC-323-32 each flow's class once %s", when), func(t *testing.T) { h.checkFixtures(t, when, fs) })
		snap = h.snapshot(t, ids)
	}
	t.Run("TC-323-35 only what follows the previous release's marks is recorded", func(t *testing.T) { h.tc35(t, before) })
	t.Run("TC-323-33 the Job's write joins it; a direct write is unattributed", func(t *testing.T) {
		h.tc33(t, jobID, target, direct)
	})
	t.Run("TC-323-57 the move's partial import joins its Job", func(t *testing.T) { h.tc57(t, importJob, imported) })
	t.Run("TC-323-34 K-LOGPII: the stored events' personal fields, and none in the record", func(t *testing.T) { h.tc34(t, fs) })

	// The restart: a new drain, Recorder and ring over the same database
	// and marks, then a third pass.
	h.life.stop()
	h.life = h.start(t, true)
	h.life.pass(t)
	t.Cleanup(h.life.stop)
	t.Run("TC-323-32 nothing changes after the restart", func(t *testing.T) {
		h.checkFixtures(t, "after the restart", fs)
		if got := h.snapshot(t, ids); !sameCounts(got, snap) {
			t.Errorf("records per account changed across the restart: %v, then %v", snap, got)
		}
	})
	t.Run("TC-323-33 TC-323-57 nothing recorded again after the restart", func(t *testing.T) {
		h.tc33(t, jobID, target, direct)
		h.tc57(t, importJob, imported)
	})
}

func sameCounts(a, b map[string]int) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// allIDs is every stored user and admin event's id now.
func (h *lc4) allIDs(t *testing.T) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, p := range []string{"/events", "/admin-events"} {
		_, b := h.r.admin(t).must(http.StatusOK, http.MethodGet, p+"?max=100000", nil)
		var evs []struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(b, &evs); err != nil {
			t.Fatal(err)
		}
		for _, e := range evs {
			out[e.ID] = true
		}
	}
	return out
}

// tc35: no event stored before the previous release's marks has a record,
// and some after it do.
func (h *lc4) tc35(t *testing.T, before map[string]bool) {
	rs, err := h.db.Query(`SELECT id FROM audit_records WHERE id LIKE 'kc:%'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	n := 0
	for rs.Next() {
		var id string
		if err := rs.Scan(&id); err != nil {
			t.Fatal(err)
		}
		n++
		ev := strings.TrimPrefix(strings.TrimPrefix(id, "kc:user:"), "kc:admin:")
		if before[ev] {
			t.Errorf("%s was stored before the previous release's mark and was recorded", id)
		}
	}
	if n == 0 {
		t.Error("nothing after the marks was recorded")
	}
}

// flows runs each flow on its own fixture account and returns them.
func (h *lc4) flows(t *testing.T) []lc4Fixture {
	t.Helper()
	r := h.r
	var fs []lc4Fixture
	add := func(name string, class audit.Class) lc4Fixture {
		a := r.account(t, "lc4-"+name, nil)
		return lc4Fixture{account: a, email: a.name + "@rules.invalid", class: class}
	}

	// A sign-in.
	f := add("signin", audit.ClassSignIn)
	r.fresh(t).signIn(r.homeConsole(), f.name, f.pw).code(t)
	fs = append(fs, f)

	// A wrong password.
	f = add("wrong", audit.ClassSignInFailed)
	wrong, err := randomSecret(r.env.h.cfg.Rand)
	if err != nil {
		t.Fatal(err)
	}
	defer wrong.Destroy()
	if a := r.fresh(t).signIn(r.homeConsole(), f.name, wrong); a.loc != nil && a.loc.Path == callbackPath {
		t.Fatal("a wrong password signed in")
	}
	fs = append(fs, f)

	// A sign-out: an app sign-in, then the app door's logout confirmation.
	// It is at the app door because the home door drops the sign-in cookies
	// on the way in (door.ssoCookies), so no home-door session can be ended.
	sa := r.account(t, "lc4-signout", map[string][]string{"rasputin_app_role": {"user"}})
	f = lc4Fixture{account: sa, email: sa.name + "@rules.invalid", class: audit.ClassSignOut}
	g := r.fresh(t)
	g.signIn(r.appClient(rulesAppClients), f.name, f.pw).code(t)
	h.signOut(t, g, f.id)
	fs = append(fs, f)

	// A sign-up, with first and last names.
	fs = append(fs, h.signUp(t))

	// A password change at the required action.
	pa, pg, page := r.passwordChangePage(t, "lc4-change")
	next, err := randomSecret(r.env.h.cfg.Rand)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Destroy()
	r.post(t, pg, page, "kc-passwd-update-form", map[string]string{
		"password-new": string(next.Reveal()), "password-confirm": string(next.Reveal())}).code(t)
	fs = append(fs, lc4Fixture{account: pa, email: pa.name + "@rules.invalid", class: audit.ClassPasswordChanged})

	// A reset at the reset door.
	fs = append(fs, h.reset(t))

	// A mismatched confirmation.
	ma, mg, mpage := r.passwordChangePage(t, "lc4-mismatch")
	other, err := randomSecret(r.env.h.cfg.Rand)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Destroy()
	if got := r.post(t, mg, mpage, "kc-passwd-update-form", map[string]string{
		"password-new": string(next.Reveal()), "password-confirm": string(other.Reveal())}); got.pageID() != "login-login-update-password" {
		t.Fatalf("a mismatched confirmation opened %q", got.pageID())
	}
	fs = append(fs, lc4Fixture{account: ma, email: ma.name + "@rules.invalid", class: audit.ClassMethodFailed})

	// An authenticator app.
	f = add("app", audit.ClassMethodAdded)
	f.kind = profile.KindAuthenticatorApp
	r.requireActions(t, f.account, flows.ActionConfigureTOTP)
	tg := r.fresh(t)
	done, _ := r.enrolTOTP(t, tg, tg.signIn(r.homeConsole(), f.name, f.pw))
	done.code(t)
	fs = append(fs, f)

	// A passkey, registered on a virtual authenticator.
	if bctx := r.browser(t); bctx != nil {
		f = add("passkey", audit.ClassMethodAdded)
		f.kind = profile.KindPasskey
		k := r.keyTab(t, bctx, originOf(r.homeConsole()))
		r.registerKey(t, k, f.account, r.homeConsole(), false)
		fs = append(fs, f)
	}

	// A lockout, by T272's method.
	fs = append(fs, h.lockout(t))
	r.settle(t)
	return fs
}

var (
	formActionRE  = regexp.MustCompile(`<form[^>]*action="([^"]*)"`)
	sessionCodeRE = regexp.MustCompile(`name="session_code" value="([^"]*)"`)
)

// signOut opens an app's logout page at the app door and confirms it. The
// account's sessions are read before and after, so a confirmation that ends
// nothing fails here, naming what the identity service answered, rather
// than as a missing signout record later.
func (h *lc4) signOut(t *testing.T, g *goClient, id string) {
	t.Helper()
	app := h.r.sites.Table.App.Host
	if n := h.r.sessionCount(t, id); n != 1 || identityOf(g.jar, app) == "" {
		t.Fatalf("before the sign-out the account holds %d sessions, and the client holds an identity cookie for the app door: %v",
			n, identityOf(g.jar, app) != "")
	}
	page := g.follow(h.r.appURL("/realms/rasputin/protocol/openid-connect/logout?client_id=" + rulesAppClients))
	if page.pageID() != "login-logout-confirm" {
		t.Fatalf("the logout page is %q (%d)", page.pageID(), page.status)
	}
	act, code := formActionRE.FindSubmatch(page.body), sessionCodeRE.FindSubmatch(page.body)
	if act == nil || code == nil {
		t.Fatal("the logout page has no confirmation form")
	}
	action, err := page.at.Parse(html.UnescapeString(string(act[1])))
	if err != nil {
		t.Fatal(err)
	}
	h.r.settle(t)
	got := g.send(http.MethodPost, action.String(), url.Values{"session_code": {html.UnescapeString(string(code[1]))}, "confirmLogout": {"Sign out"}}, nil)
	if got.status >= 300 && got.status < 400 && got.loc != nil {
		got = g.follow(got.at.ResolveReference(got.loc).String())
	}
	if n := h.r.sessionCount(t, id); got.status >= 400 || n != 0 {
		t.Fatalf("the logout confirmation answered %d, page %q %q, and the account still holds %d sessions",
			got.status, got.pageID(), got.sentence(), n)
	}
}

// signUp creates an account at the home door with first and last names.
func (h *lc4) signUp(t *testing.T) lc4Fixture {
	t.Helper()
	r := h.r
	pw, err := randomSecret(r.env.h.cfg.Rand)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pw.Destroy)
	f := lc4Fixture{account: account{name: "lc4-signup", pw: pw}, email: "lc4-signup@rules.invalid", first: "Lcfourfirst", last: "Lcfourlast",
		class: audit.ClassAccountCreated}
	// The door admits account creation only from the home network's subnets
	// (doorNetwork: 127.0.0.0/24, less the tailnet 127.0.0.64/26). fresh's
	// addresses are 127.0.1.x and later, off the home network, so the sign-up
	// comes from a home address of its own, as tc07 and tc22 do.
	const source = "127.0.0.52"
	g := r.client(t, source)
	a := g.follow(r.homeAuth(baselineConsole, map[string]string{"prompt": "create"}))
	if a.pageID() != "login-register" {
		t.Fatalf("the sign-up from %s at the home door opened %q (%d) %q, want login-register", source, a.pageID(), a.status, a.sentence())
	}
	r.post(t, g, a, "kc-register-form", map[string]string{
		"username": f.name, "email": f.email, "firstName": f.first, "lastName": f.last,
		"password": string(pw.Reveal()), "password-confirm": string(pw.Reveal()),
	}).code(t)
	_, out := r.admin(t).must(http.StatusOK, http.MethodGet, "/users?exact=true&username="+f.name, nil)
	var users []struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(out, &users); err != nil || len(users) != 1 {
		t.Fatalf("the sign-up made %d accounts (%v)", len(users), err)
	}
	f.id = users[0].ID
	return f
}

// reset gives an account recovery codes, then resets its password at the
// home door's reset with one.
func (h *lc4) reset(t *testing.T) lc4Fixture {
	t.Helper()
	r := h.r
	a := r.account(t, "lc4-reset", nil)
	r.requireActions(t, a, flows.ActionRecoveryCodes)
	g := r.fresh(t)
	done, codes := r.saveCodes(t, g, g.signIn(r.homeConsole(), a.name, a.pw))
	done.code(t)
	start := auth.ResetStartURL(r.sites.Table.Home, "rasputin-reset-home", callbackOn(ConsoleHost))
	rg := r.fresh(t)
	page := rg.follow(start)
	if page.pageID() != pageChooseUser {
		t.Fatalf("the reset start reached %q (%d)", page.pageID(), page.status)
	}
	page = r.post(t, rg, page, "kc-reset-password-form", map[string]string{"username": a.name})
	if page.pageID() != pageRecoveryCode {
		t.Fatalf("the reset asked %q, want the recovery code", page.pageID())
	}
	page = r.post(t, rg, page, "kc-recovery-code-login-form", map[string]string{"recoveryCodeInput": codes[0]})
	if page.pageID() != pageUpdatePassword {
		t.Fatalf("the recovery code led to %q, want the new password", page.pageID())
	}
	next, err := randomSecret(r.env.h.cfg.Rand)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Destroy()
	if got := r.post(t, rg, page, "kc-passwd-update-form", map[string]string{
		"password-new": string(next.Reveal()), "password-confirm": string(next.Reveal())}); got.status >= 400 {
		t.Fatalf("the new password answered %d (%q)", got.status, got.pageID())
	}
	return lc4Fixture{account: a, email: a.name + "@rules.invalid", class: audit.ClassPasswordChanged}
}

// lockout holds an account by T272's method: failureFactor wrong passwords
// straight to the service, then T272's wait on the count.
func (h *lc4) lockout(t *testing.T) lc4Fixture {
	t.Helper()
	r := h.r
	a := r.account(t, "lc4-lock", nil)
	_, out := r.admin(t).must(http.StatusOK, http.MethodGet, "", nil)
	var realm struct {
		BruteForceProtected bool `json:"bruteForceProtected"`
		FailureFactor       int  `json:"failureFactor"`
	}
	if err := json.Unmarshal(out, &realm); err != nil || !realm.BruteForceProtected || realm.FailureFactor < 1 || realm.FailureFactor > 1000 {
		t.Fatalf("the realm's brute-force settings: protected %v, failureFactor %d (%v)", realm.BruteForceProtected, realm.FailureFactor, err)
	}
	up := r.upstreamClient(t)
	page := up.follow(r.env.KeycloakUpstream().String() + "/realms/rasputin/protocol/openid-connect/auth?" +
		doorAuthQuery("rasputin-account", r.sites.Table.App.Host, nil))
	for range realm.FailureFactor {
		if page.pageID() != "login-login" {
			t.Fatalf("a wrong password led to %q", page.pageID())
		}
		page = up.submit(page, "kc-form-login", map[string]string{"username": a.name, "password": "not the password"})
	}
	if bf := r.awaitFailures(t, a.id, realm.FailureFactor); !bf.Disabled {
		t.Fatalf("attack detection does not hold the account after %d failures: %+v", realm.FailureFactor, bf)
	}
	return lc4Fixture{account: a, email: a.name + "@rules.invalid", class: audit.ClassAccountLocked}
}

// adminWrites makes TC-323-33's two writes: an accounts.set_roles step's
// role write, under its Job's context and after its started record, through
// the api's noted session; and a direct write through the Admin API, outside
// the api. It returns the job id and the two accounts.
func (h *lc4) adminWrites(t *testing.T) (job, direct, target string) {
	t.Helper()
	r := h.r
	submitter := r.account(t, "lc4-submitter", nil)
	tgt := r.account(t, "lc4-target", nil)
	dir := r.account(t, "lc4-direct", nil)
	job = "lc4-job-" + uuid4(t)
	if err := h.life.rec.Record(t.Context(), audit.Record{ID: audit.JobStartedID(job), Class: audit.ClassJob,
		Outcome: audit.OutcomeStarted, Actor: submitter.id, Subject: tgt.id, Action: accounts.KindSetRoles, Ref: job,
		Capability: "iam"}); err != nil {
		t.Fatal(err)
	}
	users, err := accounts.NewUsers(accounts.UsersDeps{Admin: h.life.session, Realm: baselineRealm, ConsoleClient: baselineConsole})
	if err != nil {
		t.Fatal(err)
	}
	if err := users.AddConsoleRole(jobs.ContextWithJobID(t.Context(), job), tgt.id, "viewer"); err != nil {
		t.Fatalf("the Job's role write: %v", err)
	}
	user := r.user(t, dir)
	user["lastName"] = "Directly"
	r.admin(t).must(http.StatusNoContent, http.MethodPut, "/users/"+dir.id, user)
	h.submitter = submitter.id
	return job, dir.id, tgt.id
}

// partialImport imports two accounts in one partial import under a system
// Job's context (no started record), as the move does.
func (h *lc4) partialImport(t *testing.T) ([]string, string) {
	t.Helper()
	job := "lc4-move-" + uuid4(t)
	ids := []string{uuid4(t), uuid4(t)}
	body := map[string]any{"ifResourceExists": "FAIL", "users": []map[string]any{
		{"id": ids[0], "username": "lc4-moved-a", "enabled": true},
		{"id": ids[1], "username": "lc4-moved-b", "enabled": true},
	}}
	if _, err := h.life.session.Admin(jobs.ContextWithJobID(t.Context(), job), http.MethodPost,
		"/admin/realms/"+url.PathEscape(baselineRealm)+"/partialImport", body, nil); err != nil {
		t.Fatalf("the partial import: %v", err)
	}
	return ids, job
}

// identityRow is one identity-change record's columns.
type identityRow struct {
	id, actor, ref, budget, action string
}

func (h *lc4) identityRows(t *testing.T, subject string) []identityRow {
	t.Helper()
	rs, err := h.db.Query(`SELECT id, actor, ref, budget, action FROM audit_records WHERE class = 'identity-change' AND subject = ?`, subject)
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	var out []identityRow
	for rs.Next() {
		var x identityRow
		if err := rs.Scan(&x.id, &x.actor, &x.ref, &x.budget, &x.action); err != nil {
			t.Fatal(err)
		}
		out = append(out, x)
	}
	return out
}

func (h *lc4) tc33(t *testing.T, job, target, direct string) {
	joined := 0
	for _, x := range h.identityRows(t, target) {
		if x.ref == job {
			joined++
			if x.actor != h.submitter || x.budget != audit.BudgetActions {
				t.Errorf("the Job's identity-change %+v: want actor %s in actions", x, h.submitter)
			}
		}
	}
	if joined != 1 {
		t.Errorf("%d identity-change records joined to the Job, want 1", joined)
	}
	updates := 0
	for _, x := range h.identityRows(t, direct) {
		if x.actor != "" || x.ref != "" || x.budget != audit.BudgetActions {
			t.Errorf("a direct write's record %+v is attributed", x)
		}
		if x.action == "USER.UPDATE" {
			updates++
		}
	}
	if updates != 1 {
		t.Errorf("%d unattributed USER.UPDATE records of the direct write, want 1", updates)
	}
}

func (h *lc4) tc57(t *testing.T, job string, imported []string) {
	for _, id := range imported {
		rows := h.identityRows(t, id)
		if len(rows) == 0 {
			t.Errorf("no identity-change record of the imported account %s", id)
		}
		for _, x := range rows {
			if x.actor != audit.ActorSystem || x.ref != job || x.budget != audit.BudgetActions {
				t.Errorf("the imported %s's record %+v: want system, ref %s, actions", id, x, job)
			}
		}
	}
}

// tc34: each flow's stored events carry exactly K-LOGPII's personal fields
// (userId, ipAddress, details.username; and email, first_name and last_name
// on REGISTER), no stored admin event holds a representation, and no record
// holds a fixture's username, email or names.
func (h *lc4) tc34(t *testing.T, fs []lc4Fixture) {
	allowed := map[string]bool{"username": true}
	// The realm's user profile has no last name (flows.ApplyProfile drops
	// lastName): the form renders no last-name field, and REGISTER stores
	// none even though signUp posts lastName.
	register := map[string]bool{"username": true, "email": true, "first_name": true}
	var needles []string
	for _, f := range fs {
		needles = append(needles, f.name, f.email)
		if f.first != "" {
			needles = append(needles, f.first, f.last)
		}
		for _, e := range h.storedRaw(t, f.id) {
			typ, _ := e["type"].(string)
			if uid, _ := e["userId"].(string); uid != f.id {
				t.Errorf("%s's %s has userId %q", f.name, typ, uid)
			}
			if _, ok := e["ipAddress"]; !ok {
				t.Errorf("%s's %s has no ipAddress", f.name, typ)
			}
			details, _ := e["details"].(map[string]any)
			want := allowed
			if typ == "REGISTER" {
				want = register
				// The event's shape for the reviewer: its detail keys, never
				// their values.
				t.Logf("the stored REGISTER event's detail keys: %v", slices.Sorted(maps.Keys(details)))
				for k := range register {
					if _, ok := details[k]; !ok {
						t.Errorf("REGISTER has no %s detail", k)
					}
				}
				if _, ok := details["last_name"]; ok {
					t.Error("REGISTER holds a last_name detail, which the realm's profile does not have")
				}
			}
			for k, v := range details {
				s, _ := v.(string)
				personal := s == f.name || s == f.email || (f.first != "" && (s == f.first || s == f.last))
				if personal && !want[k] {
					t.Errorf("%s's %s carries a personal detail %s the K-LOGPII row does not state", f.name, typ, k)
				}
			}
		}
	}
	_, out := h.r.admin(t).must(http.StatusOK, http.MethodGet, "/admin-events?max=100000", nil)
	var admins []map[string]any
	if err := json.Unmarshal(out, &admins); err != nil || len(admins) == 0 {
		t.Fatalf("the stored admin events: %d (%v)", len(admins), err)
	}
	for _, e := range admins {
		if _, ok := e["representation"]; ok {
			t.Errorf("an admin event on %v holds a representation", e["resourcePath"])
		}
	}
	rs, err := h.db.Query(`SELECT id, class, actor, via, subject, target_id, action, ref, source, detail FROM audit_records`)
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	for rs.Next() {
		cols := make([]string, 10)
		ptrs := make([]any, 10)
		for i := range cols {
			ptrs[i] = &cols[i]
		}
		if err := rs.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		row := strings.Join(cols, "|")
		for _, n := range needles {
			if strings.Contains(row, n) {
				t.Errorf("the record %s holds the fixture's %q", cols[0], n)
			}
		}
	}
	if err := rs.Err(); err != nil {
		t.Fatal(err)
	}
}

// TestHistoryConsoleSignOut_AgainstPinnedKeycloak (geekdojo/geekdojo-brain#323;
// lifecycle.md §5.4, audit-record.md "Session end"): a console sign-out,
// POST /api/auth/logout on the console rig's auth service as main wires it,
// ends the identity session it was signed in under, and the history records
// it once. Only the normal path: the sign-out's session end succeeds. It
// runs on a console rig of its own, as TestConsole_AgainstPinnedKeycloak
// does, since the sign-in rules' rig carries no console api.
func TestHistoryConsoleSignOut_AgainstPinnedKeycloak(t *testing.T) {
	p := NewPackage(func() (Config, error) {
		c, err := ConfigFromEnv()
		c.DoorMode = true
		return c, err
	})
	if !p.RequireTheme(t) {
		return
	}
	env := p.Env(t)
	if env == nil {
		return
	}
	t.Cleanup(func() {
		if err := env.Close(context.Background()); err != nil {
			t.Errorf("identitytest: teardown proof failed: %v", err)
		}
	})
	importBaseline(t, env)
	r := newConsoleRig(t, env)
	leaf, err := env.CA().MintLeafToDisk(t.TempDir(), tlsca.LeafSpec{Usage: tlsca.UsageClient, CommonName: "rasputin-api"})
	if err != nil {
		t.Fatal(err)
	}
	h := &lc4{path: filepath.Join(t.TempDir(), "rasputin.db"), marks: &doorMarks{m: map[string]string{}},
		client: productionClient(t, env, leaf)}
	h.life = h.start(t, true)
	t.Cleanup(h.life.stop)
	r.history.to(h.life.rec) // the api's own records go into the history, as main wires them
	if h.db, err = sql.Open("sqlite", h.path); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.db.Close() })

	const name, from = "lc4-console-signout", "127.0.0.53"
	id, pw := r.fixture(t, name, "viewer")
	api := r.admin(t)
	_, out := api.must(http.StatusOK, http.MethodGet, "/users/"+id, nil)
	var rep map[string]any
	if err := json.Unmarshal(out, &rep); err != nil {
		t.Fatal(err)
	}
	rep["attributes"] = map[string][]string{"rasputin_app_role": {"user"}}
	api.must(http.StatusNoContent, http.MethodPut, "/users/"+id, rep)

	c := r.signInGo(t, from, name, pw)
	if got := gated(t, c); got != http.StatusOK {
		t.Fatalf("a gated route after the console sign-in: %d, want 200", got)
	}
	jar, ok := c.Jar.(*cookiejar.Jar)
	if !ok {
		t.Fatal("the console sign-in's client holds no cookie jar")
	}
	g := &goClient{t: t, jar: jar, c: r.sites.Client(netip.MustParseAddr(from), jar)}
	silent := func(a doorAnswer) bool {
		return a.loc != nil && a.loc.Path == callbackPath && a.loc.Query().Get("code") != ""
	}
	// The home door's authorization starts at the console's own sign-in
	// route, as the launcher's does: the console client takes only the
	// console's callback. A code given silently would land on that callback,
	// never on the sign-in page.
	homeStart := "https://" + ConsoleHost + "/api/auth/signin"
	home, app := g.follow(homeStart), g.follow(r.appAuth(doorTestApp, nil))
	t.Logf("before the sign-out, the jar's new authorizations: home door page %q code %v, app door page %q code %v",
		home.pageID(), silent(home), app.pageID(), silent(app))

	// (1) the identity session: exactly one before, none after.
	if n := r.sessionCount(t, id); n != 1 {
		t.Fatalf("before the console sign-out the account holds %d identity sessions, want 1", n)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+ConsoleHost+"/api/auth/logout", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/auth/logout answered %d, want 200", resp.StatusCode)
	}
	t.Run("the console sign-out ends the identity session", func(t *testing.T) {
		if n := r.sessionCount(t, id); n != 0 {
			t.Errorf("after the console sign-out the account holds %d identity sessions, want 0", n)
		}
		if got := gated(t, c); got != http.StatusUnauthorized {
			t.Errorf("a gated route after the console sign-out: %d, want 401", got)
		}
	})

	// (2) the same jar signs in afresh at either door, and is given no code
	// without one.
	t.Run("the same jar is asked to sign in at the home and app doors", func(t *testing.T) {
		for door, target := range map[string]string{"home": homeStart, "app": r.appAuth(doorTestApp, nil)} {
			a := g.follow(target)
			if silent(a) || a.pageID() != "login-login" {
				t.Errorf("the %s door after the console sign-out: page %q (%d), code given %v; want the sign-in page and no code",
					door, a.pageID(), a.status, silent(a))
			}
		}
	})

	// (3) the history records the sign-out once: the api's own signout
	// record or a drained one, never both.
	h.life.pass(t)
	t.Run("the history holds one signout or session-ended record for it", func(t *testing.T) {
		got, _, _ := h.classes(t, id)
		own := h.apiSignOuts(t, id)
		if n := got[string(audit.ClassSignOut)] + got[string(audit.ClassSessionEnded)] + len(own); n != 1 {
			t.Errorf("the account holds %d signout and session-ended records, want 1 (drained %v, the api's own %d)", n, got, len(own))
			h.shapeOfSignOut(t, r.doorRig, id)
		}
		for _, o := range own {
			if o.actor != id || o.via != baselineConsole || o.sourceClass == "" {
				t.Errorf("the api's signout record has actor %v, via %q and source class %q; want the account, %q and a class",
					o.actor == id, o.via, o.sourceClass, baselineConsole)
			}
		}
	})
}

// apiSignOut is one signout record the api wrote itself: its actor, client
// and source class.
type apiSignOut struct{ actor, via, sourceClass string }

// apiSignOuts is the account's signout records the api wrote itself, not
// drained from the identity service.
func (h *lc4) apiSignOuts(t *testing.T, id string) []apiSignOut {
	t.Helper()
	rs, err := h.db.Query(`SELECT actor, via, source_class FROM audit_records
		WHERE class = ? AND subject = ? AND id NOT LIKE 'kc:%'`, string(audit.ClassSignOut), id)
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	var out []apiSignOut
	for rs.Next() {
		var o apiSignOut
		if err := rs.Scan(&o.actor, &o.via, &o.sourceClass); err != nil {
			t.Fatal(err)
		}
		out = append(out, o)
	}
	if err := rs.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// shapeOfSignOut logs what the identity service stored for the account:
// its user events' types and detail keys, and the admin events' resource
// types, operations and path shapes, never a value.
func (h *lc4) shapeOfSignOut(t *testing.T, r *doorRig, id string) {
	t.Helper()
	q := url.Values{"user": {id}, "max": {"1000"}}
	_, out := r.admin(t).must(http.StatusOK, http.MethodGet, "/events?"+q.Encode(), nil)
	var users []map[string]any
	if err := json.Unmarshal(out, &users); err != nil {
		t.Fatal(err)
	}
	for _, e := range users {
		details, _ := e["details"].(map[string]any)
		t.Logf("stored user event %v, detail keys %v", e["type"], slices.Sorted(maps.Keys(details)))
	}
	_, out = r.admin(t).must(http.StatusOK, http.MethodGet, "/admin-events?max=100000", nil)
	var admins []map[string]any
	if err := json.Unmarshal(out, &admins); err != nil {
		t.Fatal(err)
	}
	for _, e := range admins {
		path, _ := e["resourcePath"].(string)
		segs := strings.Split(path, "/")
		for i := 1; i < len(segs); i += 2 {
			segs[i] = "{id}"
		}
		t.Logf("stored admin event %v %v on %s", e["resourceType"], e["operationType"], strings.Join(segs, "/"))
	}
}
