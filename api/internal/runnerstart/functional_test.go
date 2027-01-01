package runnerstart

// FT-B, TC-1219-38: Start against the real ledger on SQLite, the api's real
// embedded bus (with its JOBS stream), a fake Actions service behind TLS
// that serves both organization groups' sets and a repository scope's, and
// a recording responder on the node's start subject.
//
// What it proves: each target is delivered once with GitHub's own
// registration; every refusal delivers nothing; a repeated attempt mints
// nothing, on a new Service and Ledger too; and the registration's marker
// is in no JOBS message, no database file (the -wal and -shm included), no
// log record and no error. What it does not prove: GitHub's real answers
// (FT-D, TC-1219-42, run by the verifier) or the agent's side (FT-A).

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/bus"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

// serve is the fake as an http.Handler.
func (f *fakeGitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	resp, err := f.RoundTrip(r)
	if err != nil {
		http.Error(w, "", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, v := range resp.Header {
		w.Header()[k] = v
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

type recorder struct {
	mu   sync.Mutex
	msgs []proto.RunnerWorkerStartCmd
}

func TestFunctionalStart(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "nats"), 0o700); err != nil {
		t.Fatal(err)
	}
	srv, err := bus.Start(ctx, bus.Config{Port: -1, StoreDir: filepath.Join(dir, "nats"), NoListen: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Stop)
	nc := srv.Conn()
	rec := &recorder{}
	sub, err := nc.Subscribe(proto.RunnerWorkerStartSubject(tNode), func(m *nats.Msg) {
		var cmd proto.RunnerWorkerStartCmd
		ack := proto.RunnerWorkerStartAck{OK: true}
		if err := json.Unmarshal(m.Data, &cmd); err != nil || cmd.Validate() != nil {
			ack = proto.RunnerWorkerStartAck{Refusal: proto.RunnerWorkerMalformed}
		}
		rec.mu.Lock()
		rec.msgs = append(rec.msgs, cmd)
		rec.mu.Unlock()
		b, _ := json.Marshal(ack)
		_ = m.Respond(b)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sub.Unsubscribe() })

	gh := newFakeGitHub()
	ts := httptest.NewTLSServer(gh)
	t.Cleanup(ts.Close)
	gh.locked(func() { gh.adminURL = ts.URL + "/tenant1" })
	base, _ := url.Parse(ts.URL)

	dbPath := filepath.Join(dir, "rasputin.db")
	log, logs := logkittest.New()
	tokens := &fakeTokens{scope: orgScope()}
	open := func() (*Service, *Ledger) {
		l, err := OpenLedger(ctx, dbPath, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		s, err := New(Deps{Tokens: tokens, Apps: fakeApps{}, GitHub: ts.Client(), GitHubBase: base, Bus: nc,
			Explain: fakeExplain{}, Ledger: l, Now: time.Now, Sleep: SleepContext, Log: log})
		if err != nil {
			t.Fatal(err)
		}
		return s, l
	}
	svc, ledger := open()
	var errs []string
	req := func(attempt, key string) Request {
		q := testRequest(key)
		q.AttemptID, q.Admission.Scope.AttemptID = attempt, attempt
		return q
	}
	delivered := func() int { rec.mu.Lock(); defer rec.mu.Unlock(); return len(rec.msgs) }

	// Both organization groups, each delivered once with GitHub's registration.
	for i, key := range []string{"group:11", "group:12"} {
		attempt := []string{"01HZ0000000000000000000001", "01HZ0000000000000000000002"}[i]
		res, err := svc.Start(ctx, req(attempt, key))
		if err != nil {
			t.Fatalf("%s: %v\n%s", key, err, logs.Text())
		}
		if delivered() != i+1 || res.ScaleSetID != []int64{501, 502}[i] {
			t.Fatalf("%s: %d delivered, set %d", key, delivered(), res.ScaleSetID)
		}
		rec.mu.Lock()
		got := rec.msgs[i]
		rec.mu.Unlock()
		// The positive control: the registration GitHub minted, marker and all.
		if st, err := decodeRunner(got.EncodedJITConfig); err != nil || st.AgentID != res.RunnerID || !strings.Contains(decoded(t, got.EncodedJITConfig), tMarker) {
			t.Fatalf("%s: delivered registration %+v %v", key, st, err)
		}
		gh.locked(func() { gh.nextID++ })
	}
	// Repository scope: R2's target.
	tokens.scope = repoScope()
	if _, err := svc.Start(ctx, req("01HZ0000000000000000000003", "repo:102")); err != nil || delivered() != 3 {
		t.Fatalf("repo:102: %v, %d delivered", err, delivered())
	}
	if !strings.Contains(strings.Join(gh.ops(), "\n"), "/api/v3/repos/acme/r2/actions/runners/registration-token") {
		t.Errorf("the repository's registration token: %v", gh.ops())
	}
	gh.locked(func() { gh.nextID++ })
	tokens.scope = orgScope()

	var saved []scaleSet
	refused := []struct {
		name, attempt, key string
		mod, undo          func()
		want               Code
	}{
		{"outside Targets", "01HZ0000000000000000000004", "group:13", nil, nil, CodeOtherScope},
		{"no set", "01HZ0000000000000000000005", "group:11", func() { saved, gh.sets["11/N"] = gh.sets["11/N"], nil }, func() { gh.sets["11/N"] = saved }, CodeUnbound},
		{"another set", "01HZ0000000000000000000006", "group:11",
			func() {
				gh.minted = func(id int64, n string, set int64) string {
					return mintAnswer(id, n, set+1, jitFor(map[string]any{"AgentId": id, "Ephemeral": true}))
				}
			},
			func() { gh.minted = nil }, CodeGitHubUnavailable},
		{"not ephemeral", "01HZ0000000000000000000007", "group:11",
			func() {
				gh.jit = func(id int64, _ string) string {
					return jitFor(map[string]any{"AgentId": id, "Ephemeral": false, "x": tMarker})
				}
			},
			func() { gh.jit = nil }, CodeNotEphemeral},
		{"repeat", "01HZ0000000000000000000001", "group:11", nil, nil, CodeDuplicate},
	}
	for _, c := range refused {
		if c.mod != nil {
			gh.locked(c.mod)
		}
		mints := gh.count(opGenerateJIT)
		removals := gh.count(opRemoveRunner)
		_, err := svc.Start(ctx, req(c.attempt, c.key))
		if c.undo != nil {
			gh.locked(c.undo)
		}
		ref, ok := err.(*Refusal)
		if !ok || ref.Code != c.want {
			t.Fatalf("%s: %v, want %s", c.name, err, c.want)
		}
		errs = append(errs, err.Error())
		if delivered() != 3 {
			t.Fatalf("%s: delivered", c.name)
		}
		minted := gh.count(opGenerateJIT) - mints
		if (c.want == CodeGitHubUnavailable || c.want == CodeNotEphemeral) && (minted != 1 || gh.count(opRemoveRunner)-removals != 1) {
			t.Errorf("%s: %d mints, %d removals", c.name, minted, gh.count(opRemoveRunner)-removals)
		}
		if (c.want == CodeDuplicate || c.want == CodeUnbound || c.want == CodeOtherScope) && minted != 0 {
			t.Errorf("%s: minted", c.name)
		}
		gh.locked(func() { gh.nextID++ })
	}
	// A repeat on a new Service and Ledger over the same database.
	_ = ledger.Close()
	svc2, ledger2 := open()
	mints := gh.count(opGenerateJIT)
	if _, err := svc2.Start(ctx, req("01HZ0000000000000000000002", "group:12")); err == nil || err.(*Refusal).Code != CodeDuplicate || gh.count(opGenerateJIT) != mints {
		t.Fatalf("a repeat after a restart: %v", err)
	}
	_ = ledger2.Close()

	// The sweep: JOBS, the database files, the logs and the errors.
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := js.Stream(ctx, "JOBS")
	if err != nil {
		t.Fatal(err)
	}
	info, err := stream.Info(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for seq := info.State.FirstSeq; seq <= info.State.LastSeq && info.State.Msgs > 0; seq++ {
		if m, err := stream.GetMsg(ctx, seq); err == nil && bytes.Contains(m.Data, []byte(tMarker)) {
			t.Errorf("JOBS message %d holds the marker", seq)
		}
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		b, err := os.ReadFile(dbPath + suffix)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		if bytes.Contains(b, []byte(tMarker)) {
			t.Errorf("rasputin.db%s holds the marker", suffix)
		}
	}
	for _, s := range append(errs, logs.Text()) {
		if strings.Contains(s, tMarker) {
			t.Errorf("the marker leaked: %s", s)
		}
	}
}

// locked runs fn under the fake's lock, so the server's goroutines see it.
func (f *fakeGitHub) locked(fn func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn()
}

func base64Decode(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }

func decoded(t *testing.T, jit proto.RunnerJIT) string {
	t.Helper()
	b, err := base64Decode(jit.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	var files map[string]string
	if err := json.Unmarshal(b, &files); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	for _, v := range files {
		d, _ := base64Decode(v)
		out.Write(d)
	}
	return out.String()
}
