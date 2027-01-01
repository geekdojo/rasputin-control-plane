package runnerstart

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/ghapp"
	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
	"github.com/nats-io/nats.go"
)

// Synthetic markers only. tMarker is in every registration the fake mints
// and in every token it hands out, so a leak of any of them is found by one
// search.
const (
	tMarker   = "RRP1219MARKER"
	tApp      = "app-1"
	tPool     = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
	tAttempt  = "01BX5ZZKBKACTAV9WEVGEMMVRZ"
	tNode     = "c-1"
	tAdminURL = "https://pipelines.example.test/tenant1"
)

var tBase = &url.URL{Scheme: "https", Host: "github.com"}

func orgScope() proto.GitHubScope {
	return proto.GitHubScope{Kind: proto.GitHubScopeOrganization, ScaleSetName: "N",
		Account: proto.GitHubAccount{ID: 7, Login: "acme", Type: "Organization"},
		RunnerGroups: []proto.GitHubRunnerGroup{
			{ID: 11, Name: "g1", Kind: proto.GitHubGroupPrivate},
			{ID: 12, Name: "g2", Kind: proto.GitHubGroupPublic, PublicAllowed: true},
		}}
}

func repoScope() proto.GitHubScope {
	return proto.GitHubScope{Kind: proto.GitHubScopeRepository, ScaleSetName: "N",
		Account:      proto.GitHubAccount{ID: 7, Login: "acme", Type: "Organization"},
		Repositories: []proto.GitHubRepository{{ID: 101, FullName: "acme/r1", Private: true}, {ID: 102, FullName: "acme/r2", Private: true}}}
}

func testAdmission() proto.RunnerWorkerAdmitCmd {
	return proto.RunnerWorkerAdmitCmd{
		Version: 1, NodeID: tNode, CorrelationID: "corr-1",
		Scope: proto.RunnerWorkerScope{PoolID: tPool, Generation: 5, AttemptID: tAttempt},
		Image: proto.RunnerWorkerImage{Repository: proto.RunnerWorkerRepository, Arch: "arm64",
			Digest: "sha256:" + strings.Repeat("ab", 32)},
		Budget: proto.RunnerWorkerBudget{
			CPUMillis: 1000, MemoryBytes: 256 << 20, Pids: 256, MinFreeDiskBytes: 1 << 20,
			Scratch: proto.RunnerWorkerScratch{HomeBytes: 16 << 20, WorkBytes: 32 << 20, TmpBytes: 16 << 20, DiagBytes: 4 << 20, CredBytes: 1 << 20},
		},
		Reach: proto.RunnerWorkerReach{EgressMode: "github"},
	}
}

func testRequest(key string) Request {
	return Request{AppID: tApp, PoolID: tPool, NodeID: tNode, Admission: testAdmission(), AttemptID: tAttempt, TargetKey: key}
}

// jitFor is a registration: a base64 JSON map whose .runner is base64 JSON.
func jitFor(runner any) string {
	rb, _ := json.Marshal(runner)
	m, _ := json.Marshal(map[string]string{
		".runner":                base64.StdEncoding.EncodeToString(rb),
		".credentials":           base64.StdEncoding.EncodeToString([]byte(`{"Scheme":"OAuth","Data":{"clientId":"` + tMarker + `"}}`)),
		".credentials_rsaparams": base64.StdEncoding.EncodeToString([]byte(`{"d":"` + tMarker + `"}`)),
	})
	return base64.StdEncoding.EncodeToString(m)
}

type ghCall struct {
	method, url, auth, body string
}

// answer overrides one call: status and body.
type answer struct {
	status int
	body   string
}

// fakeGitHub is GitHub and the Actions service behind one RoundTripper. It
// knows the sets in sets (keyed group/name), mints runner nextID, and
// answers with the next of seq[op], else override[op], where one is set.
type fakeGitHub struct {
	mu       sync.Mutex
	calls    []ghCall
	sets     map[string][]scaleSet
	nextID   int64
	jit      func(id int64, name string) string // the minted registration
	minted   func(id int64, name string, set int64) string
	override map[string]answer
	seq      map[string][]answer
	err      map[string]error
	// adminURL is the Actions service the admin connection names.
	adminURL string
}

func newFakeGitHub() *fakeGitHub {
	return &fakeGitHub{
		sets: map[string][]scaleSet{
			"11/N":        {{ID: 501, Name: "N", RunnerGroupID: 11}},
			"12/N-public": {{ID: 502, Name: "N-public", RunnerGroupID: 12}},
			"1/N":         {{ID: 503, Name: "N", RunnerGroupID: 1}},
		},
		nextID:   9001,
		adminURL: tAdminURL,
		override: map[string]answer{},
		seq:      map[string][]answer{},
		err:      map[string]error{},
	}
}

func opOf(r *http.Request) string {
	p := r.URL.Path
	switch {
	case strings.HasSuffix(p, "/registration-token"):
		return opRegistrationToken
	case strings.HasSuffix(p, "/actions/runner-registration"):
		return opAdminConnection
	case strings.HasSuffix(p, "/generatejitconfig"):
		return opGenerateJIT
	case strings.HasSuffix(p, "/runnerscalesets"):
		return opScaleSet
	case strings.Contains(p, "/agents/"):
		return opRemoveRunner
	}
	return "unknown"
}

func reply(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"X-Github-Request-Id": {"REQ-" + strconv.Itoa(status)}},
		Body: io.NopCloser(strings.NewReader(body))}
}

func (f *fakeGitHub) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, ghCall{r.Method, r.URL.String(), r.Header.Get("Authorization"), string(body)})
	op := opOf(r)
	if err := f.err[op]; err != nil {
		return nil, err
	}
	if q := f.seq[op]; len(q) > 0 {
		f.seq[op] = q[1:]
		return reply(q[0].status, q[0].body), nil
	}
	if a, ok := f.override[op]; ok {
		return reply(a.status, a.body), nil
	}
	switch op {
	case opRegistrationToken:
		return reply(201, `{"token":"reg-`+tMarker+`","expires_at":"2026-12-31T13:00:00Z"}`), nil
	case opAdminConnection:
		return reply(201, `{"url":"`+f.adminURL+`","token":"admin-`+tMarker+`"}`), nil
	case opScaleSet:
		q := r.URL.Query()
		sets := f.sets[q.Get("runnerGroupId")+"/"+q.Get("name")]
		b, _ := json.Marshal(map[string]any{"count": len(sets), "value": sets})
		return reply(200, string(b)), nil
	case opGenerateJIT:
		var in struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(body, &in)
		parts := strings.Split(r.URL.Path, "/")
		set, _ := strconv.ParseInt(parts[len(parts)-2], 10, 64)
		id := f.nextID
		if f.minted != nil {
			return reply(200, f.minted(id, in.Name, set)), nil
		}
		jit := jitFor(ghRunner(id, in.Name, "True"))
		if f.jit != nil {
			jit = f.jit(id, in.Name)
		}
		b, _ := json.Marshal(map[string]any{"runner": map[string]any{"id": id, "name": in.Name, "runnerScaleSetId": set}, "encodedJITConfig": jit})
		return reply(200, string(b)), nil
	case opRemoveRunner:
		return reply(204, ""), nil
	}
	return reply(404, ""), nil
}

func (f *fakeGitHub) snapshot() []ghCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]ghCall(nil), f.calls...)
}

func (f *fakeGitHub) ops() []string {
	var out []string
	for _, c := range f.snapshot() {
		u, _ := url.Parse(c.url)
		out = append(out, c.method+" "+u.Host+u.Path)
	}
	return out
}

func (f *fakeGitHub) count(op string) int {
	n := 0
	for _, c := range f.snapshot() {
		r, _ := http.NewRequest(c.method, c.url, nil)
		if opOf(r) == op {
			n++
		}
	}
	return n
}

type fakeTokens struct {
	scope  proto.GitHubScope
	err    error
	calls  int
	issued []secret.Value
}

func (f *fakeTokens) Issue(_ context.Context, app *apps.App) (ghapp.Issued, error) {
	f.calls++
	if f.err != nil {
		return ghapp.Issued{}, f.err
	}
	b, _ := json.Marshal(proto.GitHubToken{Token: "inst-" + tMarker, ExpiresAt: time.Date(2026, 12, 31, 13, 0, 0, 0, time.UTC), InstallationID: 3, Scope: f.scope})
	v := secret.New(b)
	f.issued = append(f.issued, v)
	return ghapp.Issued{Reply: v, Scope: f.scope}, nil
}

type fakeApps struct{ err error }

func (f fakeApps) Get(_ context.Context, id string) (*apps.App, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &apps.App{ID: id}, nil
}

// spyBus records each request and answers with ack, or err.
type spyBus struct {
	mu   sync.Mutex
	subj []string
	data [][]byte // the caller's buffers, as passed
	copy [][]byte // copies taken at the send
	ack  proto.RunnerWorkerStartAck
	raw  []byte
	err  error
	// replies, when set, answers each call with the next one in turn.
	replies []any
	// gh, when set, has its call count taken at each send, in ghSeen.
	gh     *fakeGitHub
	ghSeen []int
}

func (b *spyBus) RequestWithContext(_ context.Context, subj string, data []byte) (*nats.Msg, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.subj = append(b.subj, subj)
	b.data = append(b.data, data)
	b.copy = append(b.copy, bytes.Clone(data))
	if b.gh != nil {
		b.ghSeen = append(b.ghSeen, len(b.gh.snapshot()))
	}
	if b.err != nil {
		return nil, b.err
	}
	if len(b.replies) > 0 {
		next := b.replies[0]
		b.replies = b.replies[1:]
		out, _ := json.Marshal(next)
		return &nats.Msg{Data: out}, nil
	}
	out := b.raw
	if out == nil {
		out, _ = json.Marshal(b.ack)
	}
	return &nats.Msg{Data: out}, nil
}

type fakeExplain struct{ node *proto.Node }

func (f fakeExplain) ExplainNoResponder(_ context.Context, subject string) inventory.NoResponder {
	return inventory.ExplainNoResponder(f.node, subject)
}

// fakeSleep records each wait and returns at once, or err.
type fakeSleep struct {
	mu    sync.Mutex
	waits []time.Duration
	err   error
}

func (f *fakeSleep) Sleep(ctx context.Context, d time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.waits = append(f.waits, d)
	if f.err != nil {
		return f.err
	}
	return ctx.Err()
}

type rig struct {
	t      *testing.T
	svc    *Service
	sleep  *fakeSleep
	gh     *fakeGitHub
	tokens *fakeTokens
	bus    *spyBus
	ledger *Ledger
	dbPath string
	rec    *logkittest.Recorder
	// secrets is every secret.Value the package created.
	secrets []secret.Value
}

var tNow = time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

func newRig(t *testing.T, scope proto.GitHubScope) *rig {
	t.Helper()
	r := &rig{t: t, gh: newFakeGitHub(), tokens: &fakeTokens{scope: scope}, bus: &spyBus{ack: proto.RunnerWorkerStartAck{OK: true}}, sleep: &fakeSleep{}}
	orig := newSecret
	newSecret = func(b []byte) secret.Value {
		v := orig(b)
		r.secrets = append(r.secrets, v)
		return v
	}
	t.Cleanup(func() { newSecret = orig })
	r.dbPath = filepath.Join(t.TempDir(), "rasputin.db")
	l, err := OpenLedger(context.Background(), r.dbPath, func() time.Time { return tNow })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	r.ledger = l
	log, rec := logkittest.New()
	r.rec = rec
	svc, err := New(Deps{Tokens: r.tokens, Apps: fakeApps{}, GitHub: &http.Client{Transport: r.gh}, GitHubBase: tBase, Bus: r.bus,
		Explain: fakeExplain{}, Ledger: l, Now: func() time.Time { return tNow }, Sleep: r.sleep.Sleep, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	r.svc = svc
	return r
}

func (r *rig) start(req Request) (Result, error) {
	r.t.Helper()
	return r.svc.Start(context.Background(), req)
}

// noMarker fails if the marker is in the logs or in s.
func (r *rig) noMarker(s ...string) {
	r.t.Helper()
	for _, x := range append(s, r.rec.Text()) {
		if strings.Contains(x, tMarker) {
			r.t.Fatalf("the marker leaked: %s", x)
		}
	}
}

// allDestroyed fails unless every token the package and the issuer made
// is destroyed.
func (r *rig) allDestroyed() {
	r.t.Helper()
	for i, v := range append(append([]secret.Value(nil), r.secrets...), r.tokens.issued...) {
		if v.Len() != 0 {
			r.t.Errorf("secret %d of %d was not destroyed", i+1, len(r.secrets)+len(r.tokens.issued))
		}
	}
}

func wantCode(t *testing.T, err error, code Code) *Refusal {
	t.Helper()
	ref, ok := err.(*Refusal)
	if !ok || ref.Code != code {
		t.Fatalf("err = %v, want refusal %s", err, code)
	}
	return ref
}

func (r *rig) runnerRow(attempt string) (int64, bool) {
	r.t.Helper()
	id, ok, err := r.ledger.Runner(context.Background(), attempt)
	if err != nil {
		r.t.Fatal(err)
	}
	return id, ok
}

// level is the level of the last record of event.
func (r *rig) level(event string) slog.Level {
	r.t.Helper()
	recs := r.rec.Records()
	slices.Reverse(recs)
	for _, rec := range recs {
		found := false
		rec.Attrs(func(a slog.Attr) bool {
			if a.Key == "event" && a.Value.String() == event {
				found = true
			}
			return true
		})
		if found {
			return rec.Level
		}
	}
	r.t.Fatalf("no %s record: %s", event, r.rec.Text())
	return 0
}

func attrs(rec slog.Record) map[string]string {
	m := map[string]string{}
	rec.Attrs(func(a slog.Attr) bool {
		m[a.Key] = a.Value.String()
		return true
	})
	return m
}

func base64Std(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// ghRunner is a .runner in the form GitHub writes into a JIT registration:
// every value a JSON string and PoolName null (the live run of F-1219-32
// observed these types). ephemeral is the Ephemeral text, such as "True".
func ghRunner(id int64, name, ephemeral string) map[string]any {
	return map[string]any{
		"AgentId": strconv.FormatInt(id, 10), "AgentName": name, "DisableUpdate": "True", "Ephemeral": ephemeral,
		"PoolId": "1", "PoolName": nil, "RunnerScaleSetId": "501", "RunnerScaleSetName": "N",
		"ServerUrl": "https://pipelines.example.test/" + tMarker, "ServerUrlV2": "https://broker.example.test/",
		"UseV2Flow": "True", "WorkFolder": "_work",
	}
}
