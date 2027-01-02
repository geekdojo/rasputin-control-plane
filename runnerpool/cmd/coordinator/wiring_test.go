package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/actions/scaleset"
	"github.com/google/uuid"

	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/runnerpool/internal/demand"
	"github.com/geekdojo/rasputin-control-plane/runnerpool/internal/ghclient"
	"github.com/geekdojo/rasputin-control-plane/runnerpool/internal/poolrelay"
	"github.com/geekdojo/rasputin-control-plane/runnerpool/internal/poolscope"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

var (
	privSet = poolscope.OwnedSet{Key: "group:7", ScaleSetID: 11, Name: "pool", RunnerGroupID: 7, Kind: proto.GitHubGroupPrivate, ConfigURL: "https://github.com/acme"}
	pubSet  = poolscope.OwnedSet{Key: "group:9", ScaleSetID: 12, Name: "pool-public", RunnerGroupID: 9, Kind: proto.GitHubGroupPublic, ConfigURL: "https://github.com/acme"}
)

// fakeConnector answers Connect from a script of errors, then with sets.
type fakeConnector struct {
	mu    sync.Mutex
	errs  []error
	sets  []poolscope.OwnedSet
	calls int
}

func (f *fakeConnector) Connect(context.Context) (*poolscope.Connection, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if len(f.errs) > 0 {
		e := f.errs[0]
		f.errs = f.errs[1:]
		return nil, e
	}
	return &poolscope.Connection{Sets: f.sets}, nil
}

// idleSession is a message session with no messages: each poll waits for
// ctx. Its shape is scaleset v0.5.0's RunnerScaleSetSession (types.go).
type idleSession struct {
	mu     sync.Mutex
	closed int
	dl     time.Duration
}

func (s *idleSession) GetMessage(ctx context.Context, _, _ int) (*scaleset.RunnerScaleSetMessage, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}
func (s *idleSession) DeleteMessage(context.Context, int) error { return nil }
func (s *idleSession) AcquireJobs(context.Context, []int64) ([]int64, error) {
	return nil, errors.New("acquired")
}
func (s *idleSession) Session() scaleset.RunnerScaleSetSession {
	return scaleset.RunnerScaleSetSession{SessionID: uuid.New(), Statistics: &scaleset.RunnerScaleSetStatistic{}}
}
func (s *idleSession) Close(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed++
	if dl, ok := ctx.Deadline(); ok {
		s.dl = time.Until(dl)
	}
	return nil
}

// retireCounter refuses every pool call with unsupported, counting Retire
// and Capacity calls.
type retireCounter struct {
	mu   sync.Mutex
	n    int
	caps int
}

func unsupported(op string) error { return &demand.Refusal{Op: op, Code: demand.CodeUnsupported} }

func (r *retireCounter) Capacity(context.Context) (demand.Capacity, error) {
	r.mu.Lock()
	r.caps++
	r.mu.Unlock()
	return demand.Capacity{}, unsupported("capacity")
}
func (r *retireCounter) Reserve(context.Context, demand.ReserveRequest) (demand.Reservation, uint64, error) {
	return demand.Reservation{}, 0, unsupported("reserve")
}
func (r *retireCounter) Start(context.Context, demand.StartRequest) (uint64, error) {
	return 0, unsupported("start")
}
func (r *retireCounter) Release(context.Context, string, string) (uint64, error) {
	return 0, unsupported("release")
}
func (r *retireCounter) Retire(context.Context, string, string) (uint64, error) {
	r.mu.Lock()
	r.n++
	r.mu.Unlock()
	return 0, unsupported("retire")
}
func (r *retireCounter) Reservations(context.Context, string, uint64) (demand.Snapshot, error) {
	return demand.Snapshot{}, unsupported("reservations")
}

func (r *retireCounter) capacityCalls() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.caps
}

type clock struct {
	mu    sync.Mutex
	waits []time.Duration
}

func (c *clock) After(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	c.waits = append(c.waits, d)
	c.mu.Unlock()
	ch := make(chan time.Time, 1)
	ch <- time.Time{}
	return ch
}

type wiringRig struct {
	conn     *fakeConnector
	pool     *retireCounter
	clock    *clock
	mu       sync.Mutex
	sessions map[string][]*idleSession
	reason   string
}

func (w *wiringRig) deps() deps {
	return deps{
		open: func(*slog.Logger, *debug.BuildInfo) (parts, string) {
			if w.reason != "" {
				return parts{}, w.reason
			}
			return parts{connector: w.conn, sessions: func(set poolscope.OwnedSet) demand.SessionFactory {
				return func(context.Context) (demand.Session, error) {
					s := &idleSession{}
					w.mu.Lock()
					w.sessions[set.Key] = append(w.sessions[set.Key], s)
					w.mu.Unlock()
					return s, nil
				}
			}, pool: w.pool}, ""
		},
		clock: w.clock, backoff: demand.DefaultBackoff(),
	}
}

func newWiringRig() *wiringRig {
	return &wiringRig{conn: &fakeConnector{sets: []poolscope.OwnedSet{privSet, pubSet}}, pool: &retireCounter{}, clock: &clock{},
		sessions: map[string][]*idleSession{}}
}

// serveUntil runs serve until until() holds, then cancels and returns the
// exit code.
func serveUntil(t *testing.T, w *wiringRig, log *slog.Logger, until func() bool) int {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan int, 1)
	go func() { done <- serve(ctx, log, nil, w.deps()) }()
	deadline := time.Now().Add(10 * time.Second)
	for !until() {
		select {
		case code := <-done:
			t.Fatalf("serve returned %d before the condition held", code)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the condition never held")
		}
		time.Sleep(2 * time.Millisecond)
	}
	cancel()
	select {
	case code := <-done:
		return code
	case <-time.After(15 * time.Second):
		t.Fatal("serve did not return after the cancel")
	}
	return -1
}

func has(rec *logkittest.Recorder, lvl slog.Level, sub string) func() bool {
	return func() bool { return len(rec.Matching(lvl, sub)) > 0 }
}

// TC-1225-28: no relay logs WARN "setup required: <reason>", waits and
// exits 0 on stop; a refused Connect logs that line and one restart-wait
// line (connect_refused) with no retry; a transport failure retries under
// backoff; a successful Connect runs one listener per set.
func TestServe_SetupAndConnect_TC1225_28(t *testing.T) {
	t.Run("setup required", func(t *testing.T) {
		log, rec := logkittest.New()
		w := newWiringRig()
		w.reason = "no app relay socket at /run/rasputin/relay/relay.sock"
		if code := serveUntil(t, w, log, has(rec, slog.LevelWarn, "setup required")); code != 0 {
			t.Fatalf("exit %d, want 0", code)
		}
		if n := len(rec.Matching(slog.LevelWarn, "setup required: no app relay socket")); n != 1 || w.conn.calls != 0 {
			t.Fatalf("%d setup records, %d Connects", n, w.conn.calls)
		}
	})
	t.Run("connect refused", func(t *testing.T) {
		for _, refusal := range []error{
			fmt.Errorf("poolscope: connect: %w", &ghclient.RelayError{Status: 409, Code: "unbound", CorrelationID: "C9"}),
			fmt.Errorf("x: %w", poolscope.ErrNameCollision),
			fmt.Errorf("x: %w", &proto.ScopeInvalidError{Reason: "group_missing"}),
		} {
			log, rec := logkittest.New()
			w := newWiringRig()
			w.conn.errs = []error{refusal, refusal}
			if code := serveUntil(t, w, log, has(rec, slog.LevelWarn, "waiting for a restart")); code != 0 {
				t.Fatalf("exit %d", code)
			}
			if w.conn.calls != 1 {
				t.Fatalf("%d Connects, want 1 (no retry)", w.conn.calls)
			}
			restart := rec.Matching(slog.LevelWarn, "waiting for a restart")
			if len(restart) != 1 || len(rec.Matching(slog.LevelWarn, "setup required: the api refused")) != 1 {
				t.Fatalf("records:\n%s", rec.Text())
			}
			if r, _ := logkittest.Attr(restart[0], "reason"); r != "connect_refused" {
				t.Fatalf("reason %q", r)
			}
			if r, _ := logkittest.Attr(restart[0], "remedy"); r != "restart the runner pool app" {
				t.Fatalf("remedy %q", r)
			}
		}
	})
	t.Run("transport retries", func(t *testing.T) {
		log, rec := logkittest.New()
		w := newWiringRig()
		w.conn.errs = []error{errors.New("dial unix: no such file"), fmt.Errorf("%w", &ghclient.RelayError{Status: 503, Code: "unavailable"})}
		serveUntil(t, w, log, func() bool { w.mu.Lock(); defer w.mu.Unlock(); return len(w.sessions) == 2 })
		if w.conn.calls != 3 {
			t.Fatalf("%d Connects, want 3", w.conn.calls)
		}
		w.clock.mu.Lock()
		waits := append([]time.Duration(nil), w.clock.waits...)
		w.clock.mu.Unlock()
		if len(waits) < 2 || waits[0] != time.Second || waits[1] != 2*time.Second {
			t.Fatalf("waits %v, want 1s then 2s first", waits)
		}
		if len(rec.Matching(slog.LevelWarn, "waiting for a restart")) != 0 {
			t.Fatal("a transport failure logged the restart-wait line")
		}
	})
	// F-1225-26: a runner group lookup that failed at the Actions service is
	// retried under backoff and then connects; a group reported under
	// another ID is still a refusal. The errors are poolscope's own
	// (reconcile.go, the organization group check): ErrScopeMismatch and
	// ErrGroupLookup around the scaleset v0.5.0 client's error, here its
	// RateLimitError for a 429 (errors.go) and an untyped 503.
	t.Run("group lookup retries", func(t *testing.T) {
		lookup := func(cause error) error {
			return fmt.Errorf("%w: %w: runner group 7 (group:7): %w", poolscope.ErrScopeMismatch, poolscope.ErrGroupLookup, cause)
		}
		log, rec := logkittest.New()
		w := newWiringRig()
		w.conn.errs = []error{lookup(&scaleset.RateLimitError{StatusCode: 429, RetryAfter: 7 * time.Second}),
			lookup(errors.New("request GET failed(status=\"503 Service Unavailable\"): unexpected status code: 503"))}
		serveUntil(t, w, log, func() bool { w.mu.Lock(); defer w.mu.Unlock(); return len(w.sessions) == 2 })
		if w.conn.calls != 3 {
			t.Fatalf("%d Connects, want 3 (two retried lookups, then connected)", w.conn.calls)
		}
		if len(rec.Matching(slog.LevelWarn, "waiting for a restart")) != 0 || len(rec.Matching(slog.LevelWarn, "setup required")) != 0 {
			t.Fatalf("a failed lookup was taken as a refusal:\n%s", rec.Text())
		}

		log, rec = logkittest.New()
		w = newWiringRig()
		w.conn.errs = []error{fmt.Errorf("%w: runner group 7 (group:7)", poolscope.ErrScopeMismatch)}
		serveUntil(t, w, log, has(rec, slog.LevelWarn, "waiting for a restart"))
		if w.conn.calls != 1 {
			t.Fatalf("%d Connects on a real mismatch, want 1 (no retry)", w.conn.calls)
		}
	})
	// F-1225-27, TC-1225-32: each connect_failed record carries its cause:
	// the error's kind, the relay's status, code and correlation id for a
	// relay 5xx, and the stage for a failed group lookup; never the
	// error's text.
	t.Run("connect_failed carries its cause", func(t *testing.T) {
		log, rec := logkittest.New()
		w := newWiringRig()
		w.conn.errs = []error{
			fmt.Errorf("poolscope: connect: %w", &ghclient.RelayError{Status: 503, Code: "unavailable", CorrelationID: "CID503"}),
			fmt.Errorf("%w: %w: runner group 7 (group:7): %w", poolscope.ErrScopeMismatch, poolscope.ErrGroupLookup,
				&scaleset.RateLimitError{StatusCode: 429}),
			errors.New("request GET https://github.com/acme-secret-repo failed"),
		}
		serveUntil(t, w, log, func() bool { w.mu.Lock(); defer w.mu.Unlock(); return len(w.sessions) == 2 })
		recs := rec.Matching(slog.LevelWarn, "the connection to the scale sets failed")
		if len(recs) != 3 {
			t.Fatalf("%d connect_failed records, want 3", len(recs))
		}
		want := []map[string]string{
			{"error_kind": "other", "status": "503", "code": "unavailable", "correlation_id": "CID503"},
			{"error_kind": "rate_limited", "stage": "runner_group_lookup"},
			{"error_kind": "other"},
		}
		for i, r := range recs {
			if ev, _ := logkittest.Attr(r, "event"); ev != "coordinator.connect_failed" {
				t.Fatalf("record %d event %q", i, ev)
			}
			for k, v := range want[i] {
				if got, _ := logkittest.Attr(r, k); got != v {
					t.Errorf("record %d: %s = %q, want %q", i, k, got, v)
				}
			}
		}
		if strings.Contains(rec.Text(), "acme-secret-repo") {
			t.Fatal("an error's text was logged")
		}
	})
	t.Run("one listener per set", func(t *testing.T) {
		log, _ := logkittest.New()
		w := newWiringRig()
		serveUntil(t, w, log, func() bool { w.mu.Lock(); defer w.mu.Unlock(); return len(w.sessions) == 2 })
		w.mu.Lock()
		defer w.mu.Unlock()
		if len(w.sessions[privSet.Key]) != 1 || len(w.sessions[pubSet.Key]) != 1 {
			t.Fatalf("sessions %v, want one per set", w.sessions)
		}
	})
}

// TC-1225-23: on stop each session is closed within 10 s, the coordinator
// logs INFO "coordinator stopping" last, exits 0 and makes no Retire.
func TestServe_Stop_TC1225_23(t *testing.T) {
	log, rec := logkittest.New()
	w := newWiringRig()
	code := serveUntil(t, w, log, func() bool {
		return len(rec.Matching(slog.LevelInfo, "message session is open")) == 2
	})
	if code != 0 {
		t.Fatalf("exit %d, want 0", code)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	for key, ss := range w.sessions {
		for _, s := range ss {
			if s.closed != 1 || s.dl <= 0 || s.dl > 10*time.Second {
				t.Fatalf("%s: closed %d with %v left", key, s.closed, s.dl)
			}
		}
	}
	recs := rec.Records()
	if last := recs[len(recs)-1]; last.Level != slog.LevelInfo || last.Message != "coordinator stopping" {
		t.Fatalf("last record %q", last.Message)
	}
	if w.pool.n != 0 {
		t.Fatalf("%d Retire calls on stop, want 0", w.pool.n)
	}
}

// tokenSource counts Token calls and answers for installation 42.
type tokenSource struct {
	mu sync.Mutex
	n  int
}

func (s *tokenSource) Token(context.Context) (ghclient.InstallationToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n++
	return ghclient.InstallationToken{Token: secret.New([]byte("ghs_x")), ExpiresAt: time.Now().Add(time.Hour), InstallationID: 42}, nil
}

// TC-1225-31: two organization targets share one client; three repository
// targets get three, all on the one token source.
func TestClientCache_OnePerConfigURL_TC1225_31(t *testing.T) {
	base := &url.URL{Scheme: "https", Host: "github.com"}
	org := proto.GitHubScope{Kind: proto.GitHubScopeOrganization, Account: proto.GitHubAccount{ID: 1, Login: "acme"}, ScaleSetName: "pool",
		RunnerGroups: []proto.GitHubRunnerGroup{{ID: 7, Name: "p", Kind: proto.GitHubGroupPrivate}, {ID: 9, Name: "q", Kind: proto.GitHubGroupPublic}}}
	repo := proto.GitHubScope{Kind: proto.GitHubScopeRepository, Account: proto.GitHubAccount{ID: 1, Login: "acme"}, ScaleSetName: "pool",
		Repositories: []proto.GitHubRepository{{ID: 1, FullName: "acme/a"}, {ID: 2, FullName: "acme/b"}, {ID: 3, FullName: "acme/c"}}}
	for _, c := range []struct {
		name  string
		scope proto.GitHubScope
		want  int
	}{{"organization", org, 1}, {"repository", repo, 3}} {
		t.Run(c.name, func(t *testing.T) {
			targets, err := c.scope.Targets(base)
			if err != nil {
				t.Fatalf("the fixture scope was refused: %v", err)
			}
			src := &tokenSource{}
			rec := &installRecorder{next: src}
			var built []string
			var sources []ghclient.TokenSource
			cache := newClientCache(rec, &http.Client{}, scaleset.SystemInfo{System: "t"},
				func(cfg ghclient.ClientConfig, s ghclient.TokenSource, b *http.Client, o ...scaleset.HTTPOption) (*scaleset.Client, error) {
					built = append(built, cfg.GitHubConfigURL)
					sources = append(sources, s)
					if cfg.InstallationID != 42 {
						t.Errorf("installation %d, want 42", cfg.InstallationID)
					}
					return ghclient.NewClient(cfg, s, b, o...)
				})
			if _, err := cache.forTarget(targets[0]); err == nil {
				t.Fatal("a client was built before any token named the installation")
			}
			if _, err := rec.Token(t.Context()); err != nil {
				t.Fatal(err)
			}
			for _, tg := range append(targets, targets...) {
				if cl, err := cache.forTarget(tg); err != nil || cl == nil {
					t.Fatalf("forTarget: %v", err)
				}
			}
			if len(built) != c.want {
				t.Fatalf("%d clients built (%v), want %d", len(built), built, c.want)
			}
			for _, s := range sources {
				if s != rec {
					t.Fatal("a client is not on the one token source")
				}
			}
		})
	}
	// A failing build is returned, and the session factory passes it on.
	rec := &installRecorder{next: &tokenSource{}}
	_, _ = rec.Token(t.Context())
	boom := errors.New("boom")
	cache := newClientCache(rec, &http.Client{}, scaleset.SystemInfo{}, func(ghclient.ClientConfig, ghclient.TokenSource, *http.Client, ...scaleset.HTTPOption) (*scaleset.Client, error) {
		return nil, boom
	})
	if _, err := cache.forTarget(proto.ScaleSetTarget{ConfigURL: "https://github.com/x"}); !errors.Is(err, boom) {
		t.Fatalf("forTarget = %v", err)
	}
	if _, err := cache.sessions(privSet)(t.Context()); !errors.Is(err, boom) {
		t.Fatalf("sessions = %v", err)
	}
}

// TC-1230-07 (with TestServe_UsesPartsPool_TC1230_07): openRelay names each
// missing or unusable relay part and builds no pool then; with the CA and
// socket there, parts.pool is a *poolrelay.Client on the same relay
// *http.Client as the token source and ledger.
func TestOpenRelay(t *testing.T) {
	log, _ := logkittest.New()
	gh := &url.URL{Scheme: "https", Host: "github.com"}
	dir := t.TempDir()
	if p, r := openRelay(log, nil, dir, gh); !strings.HasPrefix(r, "no app relay CA at ") || p.pool != nil {
		t.Fatalf("reason %q, pool %v: want setup required and no pool", r, p.pool)
	}
	ca := filepath.Join(dir, proto.AppRelayCAName)
	if err := os.WriteFile(ca, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, r := openRelay(log, nil, dir, gh); !strings.HasPrefix(r, "no app relay socket at ") {
		t.Fatalf("reason %q", r)
	}
	if err := os.WriteFile(filepath.Join(dir, proto.AppRelaySocketName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, r := openRelay(log, nil, dir, gh); !strings.Contains(r, "holds no usable certificate") {
		t.Fatalf("reason %q", r)
	}
	if err := os.WriteFile(ca, selfSignedPEM(t), 0o600); err != nil {
		t.Fatal(err)
	}
	p, r := openRelay(log, nil, dir, gh)
	if r != "" || p.connector == nil || p.sessions == nil {
		t.Fatalf("parts %+v, reason %q", p, r)
	}
	pc, ok := p.pool.(*poolrelay.Client)
	if !ok {
		t.Fatalf("parts.pool is %T, want *poolrelay.Client", p.pool)
	}
	poolClients := httpClients(reflect.ValueOf(pc), map[uintptr]bool{})
	if len(poolClients) != 1 || poolClients[0].Timeout != relayTimeout {
		t.Fatalf("the pool holds %d clients, want the one relay client", len(poolClients))
	}
	// The connector holds the token source and the ledger; every relay client
	// it reaches (the one with relayTimeout) is the pool's.
	shared := 0
	for _, c := range httpClients(reflect.ValueOf(p.connector), map[uintptr]bool{}) {
		if c.Timeout == relayTimeout {
			if c != poolClients[0] {
				t.Fatal("the token source or ledger is on another relay client than the pool")
			}
			shared++
		}
	}
	if shared != 1 {
		t.Fatalf("the connector reaches %d relay clients, want the pool's one", shared)
	}
	d := productionDeps()
	if d.clock == nil || d.open == nil {
		t.Fatalf("production deps %+v", d)
	}
}

// httpClients is every distinct *http.Client reachable from v through
// pointers, interfaces and structs.
func httpClients(v reflect.Value, seen map[uintptr]bool) []*http.Client {
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() || seen[v.Pointer()] {
			return nil
		}
		seen[v.Pointer()] = true
		if v.Type() == reflect.TypeFor[*http.Client]() {
			return []*http.Client{(*http.Client)(v.UnsafePointer())}
		}
		return httpClients(v.Elem(), seen)
	case reflect.Interface:
		if v.IsNil() {
			return nil
		}
		return httpClients(v.Elem(), seen)
	case reflect.Struct:
		var out []*http.Client
		for i := range v.NumField() {
			out = append(out, httpClients(v.Field(i), seen)...)
		}
		return out
	}
	return nil
}

// TC-1230-07: serve builds the scheduler on parts.pool, the relay's pool.
func TestServe_UsesPartsPool_TC1230_07(t *testing.T) {
	log, _ := logkittest.New()
	w := newWiringRig()
	if code := serveUntil(t, w, log, func() bool { return w.pool.capacityCalls() > 0 }); code != 0 {
		t.Fatalf("exit %d, want 0", code)
	}
}

func selfSignedPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "relay CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
