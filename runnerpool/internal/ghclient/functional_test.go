package ghclient

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/actions/scaleset"
	"github.com/actions/scaleset/listener"
)

// The functional rig for TC-1223-33 to -35: the real scaleset v0.5.0
// Client, MessageSessionClient and listener.Run, built through NewClient,
// against one httptest TLS server playing GitHub Enterprise Server's REST
// API (under /api/v3) and the Actions service. Admin tokens expire inside
// scaleset's 60 s refresh window, so every Actions request refreshes;
// installation and registration tokens are single-use; every message queue
// token answers one poll, so every cycle meets a 401 and a session refresh.

const (
	rigScaleSet  = 1
	rigInstallID = 42
	sessionID    = "6c1c2b5e-3f3e-4a3b-9d55-2b2b8a0f0c11"
)

type actionsFake struct {
	t   *testing.T
	srv *httptest.Server

	mu         sync.Mutex
	log        []string // method path auth
	installTok map[string]bool
	regTok     map[string]bool
	adminTok   map[string]bool
	queueTok   map[string]bool // true while it can answer a poll
	used       map[string]bool // installation tokens used
	n          int
	polls      int
	slowPoll   int // the poll number answered after slowDelay
	slowDelay  time.Duration
	slowDone   bool
	regFail    []int // statuses the next registration-token calls answer
	sessions   int
	acquired   int
	source     *fakeSource
	cut        int // len(log) when the source failed
}

func newActionsFake(t *testing.T, src *fakeSource) *actionsFake {
	f := &actionsFake{t: t, installTok: map[string]bool{}, regTok: map[string]bool{}, adminTok: map[string]bool{},
		queueTok: map[string]bool{}, used: map[string]bool{}, source: src}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *actionsFake) next(prefix string) string {
	f.n++
	return fmt.Sprintf("%s%04dneedle", prefix, f.n)
}

// adminJWT is an unsigned-looking JWT scaleset reads exp from, expiring in
// 30 s: inside the 60 s window, so the next Actions request refreshes.
func (f *actionsFake) adminJWT() string {
	enc := base64.RawURLEncoding
	h := enc.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	c := enc.EncodeToString([]byte(fmt.Sprintf(`{"exp":%d,"jti":"%s"}`, time.Now().Add(30*time.Second).Unix(), f.next("adm"))))
	return h + "." + c + ".c2ln"
}

func (f *actionsFake) serve(w http.ResponseWriter, r *http.Request) {
	auth := r.Header.Get("Authorization")
	_, _ = io.Copy(io.Discard, r.Body)
	f.mu.Lock()
	f.log = append(f.log, r.Method+" "+r.URL.Path+" "+auth)
	slow := false
	status, body := f.route(r, auth, &slow)
	f.mu.Unlock()
	if slow {
		time.Sleep(f.slowDelay)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func (f *actionsFake) session(tok string, canPoll bool) string {
	f.queueTok[tok] = canPoll
	return fmt.Sprintf(`{"sessionId":%q,"ownerName":"pool","runnerScaleSet":{"id":%d,"name":"pool"},"messageQueueUrl":%q,"messageQueueAccessToken":%q,"statistics":{"totalAvailableJobs":0}}`,
		sessionID, rigScaleSet, f.srv.URL+"/queue", tok)
}

// route answers r under f.mu.
func (f *actionsFake) route(r *http.Request, auth string, slow *bool) (int, string) {
	bearer := strings.TrimPrefix(auth, "Bearer ")
	admin := func() bool { return f.adminTok[bearer] }
	scaleSets := fmt.Sprintf("/actions/_apis/runtime/runnerscalesets/%d", rigScaleSet)
	switch p := r.URL.Path; {
	case r.Method == http.MethodPost && p == "/api/v3/repos/acme/repo/actions/runners/registration-token":
		if len(f.regFail) > 0 {
			s := f.regFail[0]
			f.regFail = f.regFail[1:]
			return s, `{"message":"try later"}`
		}
		issued := false
		for _, tk := range f.source.tokens() {
			issued = issued || tk == bearer
		}
		if !issued || f.used[bearer] {
			return http.StatusUnauthorized, `{"message":"Bad credentials"}`
		}
		f.used[bearer] = true
		rt := f.next("reg")
		f.regTok[rt] = true
		return http.StatusCreated, fmt.Sprintf(`{"token":%q,"expires_at":%q}`, rt, time.Now().Add(time.Hour).Format(time.RFC3339))
	case r.Method == http.MethodPost && p == "/api/v3/actions/runner-registration":
		rt := strings.TrimPrefix(auth, "RemoteAuth ")
		if !f.regTok[rt] {
			return http.StatusUnauthorized, `{}`
		}
		delete(f.regTok, rt)
		a := f.adminJWT()
		f.adminTok[a] = true
		return http.StatusOK, fmt.Sprintf(`{"url":%q,"token":%q}`, f.srv.URL+"/actions/", a)
	case r.Method == http.MethodPost && p == scaleSets+"/sessions":
		if !admin() {
			return http.StatusUnauthorized, `{}`
		}
		f.sessions++
		// The created session's queue token is already expired.
		return http.StatusOK, f.session(f.next("que"), false)
	case r.Method == http.MethodPatch && p == scaleSets+"/sessions/"+sessionID:
		if !admin() {
			return http.StatusUnauthorized, `{}`
		}
		return http.StatusOK, f.session(f.next("que"), true)
	case r.Method == http.MethodGet && p == "/queue":
		if !f.queueTok[bearer] {
			return http.StatusUnauthorized, `{}`
		}
		f.queueTok[bearer] = false
		f.polls++
		if f.polls == f.slowPoll && !f.slowDone {
			f.slowDone, *slow = true, true
		}
		job, _ := json.Marshal([]map[string]any{{"messageType": "JobAvailable", "runnerRequestId": f.polls, "acquireJobUrl": "x"}})
		return http.StatusOK, fmt.Sprintf(`{"messageId":%d,"messageType":"RunnerScaleSetJobMessages","body":%q,"statistics":{"totalAvailableJobs":1}}`,
			f.polls, string(job))
	case r.Method == http.MethodDelete && strings.HasPrefix(p, "/queue/"):
		if _, ok := f.queueTok[bearer]; !ok {
			return http.StatusUnauthorized, `{}`
		}
		return http.StatusNoContent, ``
	case r.Method == http.MethodPost && p == scaleSets+"/acquirejobs":
		if _, ok := f.queueTok[bearer]; !ok {
			return http.StatusUnauthorized, `{}`
		}
		f.acquired++
		return http.StatusOK, `{"count":1,"value":[1]}`
	}
	return http.StatusTeapot, `{}`
}

func (f *actionsFake) requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.log...)
}

// rig is the client over the fake through NewClient, with a base client
// whose Timeout is 5 s.
func rig(t *testing.T, src *fakeSource, opts ...scaleset.HTTPOption) (*actionsFake, *scaleset.Client) {
	t.Helper()
	f := newActionsFake(t, src)
	base := f.srv.Client()
	base.Timeout = 5 * time.Second
	opts = append([]scaleset.HTTPOption{scaleset.WithRetry(scaleset.RetryConfig{Max: 0})}, opts...)
	c, err := NewClient(ClientConfig{GitHubConfigURL: f.srv.URL + "/acme/repo", InstallationID: rigInstallID,
		SystemInfo: scaleset.SystemInfo{System: "test"}}, src, base, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return f, c
}

// acquiring is a Scaler that acquires every available job, counts the
// successes and stops the run after want of them.
type acquiring struct {
	session *scaleset.MessageSessionClient
	ok      int
	want    int
	cancel  context.CancelFunc
}

func (a *acquiring) Scale(ctx context.Context, m *scaleset.RunnerScaleSetMessage) error {
	if m == nil || len(m.JobAvailableMessages) == 0 {
		return nil
	}
	if _, err := a.session.AcquireJobs(ctx, []int64{m.JobAvailableMessages[0].RunnerRequestID}); err != nil {
		return err
	}
	a.ok++
	if a.ok >= a.want {
		a.cancel()
	}
	return nil
}

// TC-1223-33: the session survives token renewal and long polls are intact.
func TestListener_SurvivesTokenRenewal_TC1223_33(t *testing.T) {
	if testing.Short() {
		t.Skip("waits out a 6 s poll")
	}
	src := &fakeSource{installationID: rigInstallID}
	f, c := rig(t, src)
	f.slowPoll, f.slowDelay = 2, 6*time.Second
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	sess, err := c.MessageSessionClient(ctx, rigScaleSet, "pool")
	if err != nil {
		t.Fatal(err)
	}
	l, err := listener.New(sess, listener.Config{ScaleSetID: rigScaleSet, MaxRunners: 1})
	if err != nil {
		t.Fatal(err)
	}
	runCtx, stop := context.WithCancel(ctx)
	sc := &acquiring{session: sess, want: 3, cancel: stop}
	err = l.Run(runCtx, sc)
	if !errors.Is(err, context.Canceled) || ctx.Err() != nil {
		t.Fatalf("Run = %v (rig deadline %v), want the scaler's stop", err, ctx.Err())
	}
	reqs := f.requests()
	posts, refreshes := 0, 0
	for _, r := range reqs {
		if strings.HasPrefix(r, "POST /actions/_apis/runtime/runnerscalesets/1/sessions ") {
			posts++
		}
		if strings.HasPrefix(r, "PATCH ") {
			refreshes++
		}
		if strings.Contains(r, "/app/") || strings.Contains(r, placeholderJWT) {
			t.Errorf("a request reached /app/ or carried the placeholder: %s", r)
		}
	}
	if posts != 1 || f.sessions != 1 {
		t.Errorf("%d session creates, want exactly 1", posts)
	}
	if refreshes < 3 {
		t.Errorf("%d session refreshes, want one per cycle (3)", refreshes)
	}
	if sess.Session().SessionID.String() != sessionID {
		t.Errorf("session %s, want the one created", sess.Session().SessionID)
	}
	if n := len(src.tokens()); n < 3 || len(f.used) != n {
		t.Errorf("%d installation tokens issued, %d used; want at least 3, each used", n, len(f.used))
	}
	if sc.ok != 3 || f.acquired != 3 {
		t.Errorf("AcquireJobs succeeded %d times (fake saw %d), want 3", sc.ok, f.acquired)
	}
	if !f.slowDone {
		t.Error("the 6 s poll was never made")
	}
}

// recorder is a slog handler that keeps every record's text.
type recorder struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (r *recorder) Enabled(context.Context, slog.Level) bool { return true }
func (r *recorder) Handle(_ context.Context, rec slog.Record) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.buf.WriteString(rec.Message)
	rec.Attrs(func(a slog.Attr) bool { r.buf.WriteString(" " + a.Key + "=" + a.Value.String()); return true })
	r.buf.WriteString("\n")
	return nil
}
func (r *recorder) WithAttrs([]slog.Attr) slog.Handler { return r }
func (r *recorder) WithGroup(string) slog.Handler      { return r }
func (r *recorder) text() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buf.String()
}

// tokensOf is every token the fake and the source handed out.
func (f *actionsFake) tokensOf() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, l := range f.log {
		parts := strings.SplitN(l, " ", 3)
		if len(parts) == 3 {
			a := strings.TrimPrefix(strings.TrimPrefix(parts[2], "Bearer "), "RemoteAuth ")
			if a != "" {
				out = append(out, a)
			}
		}
	}
	return append(out, f.source.tokens()...)
}

// TC-1223-34 (F-1223-05): with scaleset's logger on a recorder, a 401 and a
// 500 from the registration-token endpoint after a token is used leave no
// installation, registration or admin token in the errors or the log.
func TestSDKErrorsHoldNoToken_TC1223_34(t *testing.T) {
	src := &fakeSource{installationID: rigInstallID}
	rec := &recorder{}
	f, c := rig(t, src, scaleset.WithLogger(slog.New(rec)))
	sess, err := c.MessageSessionClient(t.Context(), rigScaleSet, "pool")
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.regFail = []int{http.StatusUnauthorized, http.StatusInternalServerError}
	f.mu.Unlock()
	var errs []string
	for range 2 {
		_, err := sess.AcquireJobs(t.Context(), []int64{1})
		if err == nil {
			t.Fatal("AcquireJobs succeeded against a failing registration endpoint")
		}
		errs = append(errs, err.Error())
	}
	hay := strings.Join(errs, "\n") + "\n" + rec.text()
	needles := f.tokensOf()
	if len(needles) < 3 {
		t.Fatalf("only %d tokens to look for", len(needles))
	}
	if h := hits(hay, needles); len(h) != 0 {
		t.Errorf("tokens in the errors or the log: %v", h)
	}
	// Positive control: the scan finds a planted token.
	if h := hits(hay+needles[0], needles); len(h) != 1 || h[0] != needles[0] {
		t.Error("the scan does not find a planted token")
	}
	if !strings.Contains(errs[0], "401") || !strings.Contains(errs[1], "500") {
		t.Errorf("errors %q do not name the failures", errs)
	}
}

// TC-1223-35: a token source that fails on its second call stops the
// listener with an error holding no token, and no Actions request follows
// the failure.
func TestFailsClosed_TC1223_35(t *testing.T) {
	src := &fakeSource{installationID: rigInstallID, failAt: 2}
	f, c := rig(t, src)
	src.onFail = func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.cut = len(f.log)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	sess, err := c.MessageSessionClient(ctx, rigScaleSet, "pool")
	if err != nil {
		t.Fatal(err)
	}
	l, _ := listener.New(sess, listener.Config{ScaleSetID: rigScaleSet, MaxRunners: 1})
	err = l.Run(ctx, &acquiring{session: sess, want: 100, cancel: cancel})
	if err == nil || errors.Is(err, context.Canceled) || ctx.Err() != nil {
		t.Fatalf("Run = %v, want the source's failure", err)
	}
	if !strings.Contains(err.Error(), `"unavailable"`) || !strings.Contains(err.Error(), `"CID9"`) {
		t.Errorf("error %v does not carry the relay's code and correlation id", err)
	}
	if h := hits(err.Error(), f.tokensOf()); len(h) != 0 {
		t.Errorf("the error holds tokens: %v", h)
	}
	f.mu.Lock()
	after := append([]string(nil), f.log[f.cut:]...)
	f.mu.Unlock()
	if f.cut == 0 || len(after) != 0 {
		t.Errorf("requests after the failure (at %d): %v", f.cut, after)
	}
	if n := src.calls(); n != 2 {
		t.Errorf("the source was asked %d times, want 2 and no fallback", n)
	}
}
