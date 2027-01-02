package runnerpools

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// preloadBound only marks a preload that never reaches the fake as hung; no
// assertion waits on it.
const preloadBound = 10 * time.Second

// fakeSender is a PreloadSender. Each call is recorded and announced on
// started; with gate set it waits for one value from gate before it
// answers. answer decides the ack per node (OK when nil).
type fakeSender struct {
	mu       sync.Mutex
	calls    []proto.RunnerWorkerPreloadCmd
	inflight int
	high     int
	gate     chan struct{}
	started  chan string
	answer   func(node string) (proto.RunnerWorkerPreloadAck, error)
}

func newFakeSender() *fakeSender { return &fakeSender{started: make(chan string, 100)} }

func (f *fakeSender) Preload(ctx context.Context, node string, cmd proto.RunnerWorkerPreloadCmd) (proto.RunnerWorkerPreloadAck, error) {
	f.mu.Lock()
	f.calls = append(f.calls, cmd)
	f.inflight++
	f.high = max(f.high, f.inflight)
	gate, answer := f.gate, f.answer
	f.mu.Unlock()
	f.started <- node
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
		}
	}
	f.mu.Lock()
	f.inflight--
	f.mu.Unlock()
	if answer != nil {
		return answer(node)
	}
	return proto.RunnerWorkerPreloadAck{OK: true}, nil
}

func (f *fakeSender) count(node string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if node == "" || c.NodeID == node {
			n++
		}
	}
	return n
}

// preloadRig is a Preloader over a fakeSender and a settable clock, whose
// settled channel carries each node whose answer was recorded.
type preloadRig struct {
	p       *Preloader
	s       *fakeSender
	clock   *fakeClock
	log     logRec
	settled chan string
}

func newPreloadRig(t *testing.T) *preloadRig {
	t.Helper()
	r := &preloadRig{s: newFakeSender(), clock: &fakeClock{now: time.Now()}, log: newLogRec(), settled: make(chan string, 100)}
	var err error
	if r.p, err = NewPreloader(PreloaderDeps{Sender: r.s, Ctx: context.Background(), Now: r.clock.Now, Log: r.log.logger()}); err != nil {
		t.Fatal(err)
	}
	r.p.afterRun = func(n string) { r.settled <- n }
	return r
}

// settle waits until n preloads' answers are recorded.
func (r *preloadRig) settle(t *testing.T, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		select {
		case <-r.settled:
		case <-time.After(preloadBound):
			t.Fatalf("only %d of %d preloads settled", i, n)
		}
	}
}

func (r *preloadRig) ready(t *testing.T, img proto.RunnerWorkerImage, nodes ...string) map[string]bool {
	t.Helper()
	got, err := r.p.Ready(context.Background(), img, nodes)
	if err != nil {
		t.Fatalf("Ready: %v", err)
	}
	return got
}

var (
	imageA = proto.RunnerWorkerImage{Repository: proto.RunnerWorkerRepository, Arch: "arm64", Digest: digest("a")}
	imageB = proto.RunnerWorkerImage{Repository: proto.RunnerWorkerRepository, Arch: "arm64", Digest: digest("b")}
)

func TestNewPreloaderRequiresEveryDependency(t *testing.T) {
	if _, err := NewPreloader(PreloaderDeps{}); err == nil {
		t.Fatal("NewPreloader accepted no dependencies")
	}
}

// TC-1230-15: preload waves. Ready answers at once with none ready while
// the sender blocks; at most preloadWave run at any instant, and the third
// starts only when one finishes.
func TestPreloader_TC1230_15_Waves(t *testing.T) {
	r := newPreloadRig(t)
	r.s.gate = make(chan struct{})
	defer close(r.s.gate)
	var nodes []string
	for i := 0; i < 10; i++ {
		nodes = append(nodes, fmt.Sprintf("n%d", i))
	}
	if got := r.ready(t, imageA, nodes...); len(got) != 0 {
		t.Fatalf("Ready under a blocked sender = %v, want none", got)
	}
	r.p.mu.Lock()
	running, queued := r.p.running, len(r.p.queue)
	r.p.mu.Unlock()
	if running != preloadWave || queued != 10-preloadWave {
		t.Fatalf("%d running and %d queued, want %d and %d", running, queued, preloadWave, 10-preloadWave)
	}
	for i := 0; i < 10; i++ {
		select {
		case <-r.s.started:
		case <-time.After(preloadBound):
			t.Fatalf("preload %d never started", i+1)
		}
		if i >= preloadWave-1 {
			r.s.gate <- struct{}{} // one finishes, so the next may start
		}
	}
	r.settle(t, 10-1)
	if r.s.high > preloadWave {
		t.Errorf("%d preloads ran at once, want at most %d", r.s.high, preloadWave)
	}
	if n := r.s.count(""); n != 10 {
		t.Errorf("%d preloads, want 10", n)
	}
}

// TC-1230-17: a refusal, no responder or a timeout leaves the node not
// ready, with one WARN per node, digest and code that carries no agent
// text; no preload is sent again within preloadRetryAfter, and the first
// Ready after it sends again.
func TestPreloader_TC1230_17_Failed(t *testing.T) {
	const agentText = "AGENT-TEXT-c0ffee"
	for name, answer := range map[string]func(string) (proto.RunnerWorkerPreloadAck, error){
		"refusal": func(string) (proto.RunnerWorkerPreloadAck, error) {
			return proto.RunnerWorkerPreloadAck{Refusal: proto.RunnerWorkerInsufficientDisk, Message: agentText}, nil
		},
		"no responder": func(string) (proto.RunnerWorkerPreloadAck, error) {
			return proto.RunnerWorkerPreloadAck{}, errors.New("no responder: " + agentText)
		},
		"timeout": func(string) (proto.RunnerWorkerPreloadAck, error) {
			return proto.RunnerWorkerPreloadAck{}, fmt.Errorf("the request: %w", context.DeadlineExceeded)
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newPreloadRig(t)
			r.s.answer = answer
			if got := r.ready(t, imageA, "n1"); len(got) != 0 {
				t.Fatalf("Ready = %v", got)
			}
			r.settle(t, 1)
			for i := 0; i < 3; i++ {
				r.clock.advance(preloadRetryAfter / 4)
				if got := r.ready(t, imageA, "n1"); len(got) != 0 {
					t.Fatalf("Ready after a failure = %v", got)
				}
			}
			if n := r.s.count("n1"); n != 1 {
				t.Errorf("%d preloads within the retry window, want 1", n)
			}
			r.clock.advance(preloadRetryAfter / 4)
			r.ready(t, imageA, "n1")
			r.settle(t, 1)
			if n := r.s.count("n1"); n != 2 {
				t.Errorf("%d preloads after the retry window, want 2", n)
			}
			recs := r.log.events("runnerpools.preload_failed")
			if len(recs) != 1 || recs[0].Level != slog.LevelWarn {
				t.Fatalf("%d preload_failed records, want one WARN", len(recs))
			}
			a := attrsOf(recs[0])
			for _, k := range []string{"node_id", "digest", "refusal", "correlation_id"} {
				if a[k] == "" {
					t.Errorf("the record lacks %s: %v", k, a)
				}
			}
			if a["node_id"] != "n1" || a["digest"] != imageA.Digest {
				t.Errorf("record %v", a)
			}
			if strings.Contains(r.log.text(), agentText) {
				t.Error("the agent's text reached the log")
			}
		})
	}
}

// TC-1230-18 (Preloader half): the command carries the pool's digest and a
// 4 GiB floor; a second digest is not ready until its own preload verifies;
// Forget makes a node not ready and the next Ready sends at once.
func TestPreloader_TC1230_18_CommandDigestForget(t *testing.T) {
	r := newPreloadRig(t)
	r.ready(t, imageA, "n1")
	r.settle(t, 1)
	cmd := r.s.calls[0]
	if cmd.Image != imageA || cmd.MinFreeDiskBytes != 4<<30 || cmd.NodeID != "n1" || cmd.Version != proto.RunnerWorkerOpVersion {
		t.Errorf("the preload command %+v", cmd)
	}
	if err := cmd.Validate(); err != nil {
		t.Errorf("the preload command does not validate: %v", err)
	}
	if got := r.ready(t, imageA, "n1"); !got["n1"] {
		t.Fatalf("digest A verified, Ready = %v", got)
	}
	if ev := r.log.events("runnerpools.image_preloaded"); len(ev) != 1 || attrsOf(ev[0])["digest"] != imageA.Digest || attrsOf(ev[0])["node_id"] != "n1" {
		t.Errorf("image_preloaded records %d", len(ev))
	}
	r.s.gate = make(chan struct{})
	if got := r.ready(t, imageB, "n1"); got["n1"] {
		t.Fatal("digest B is ready before its preload")
	}
	r.s.gate <- struct{}{}
	r.settle(t, 1)
	if got := r.ready(t, imageB, "n1"); !got["n1"] {
		t.Fatal("digest B is not ready after its preload verified")
	}
	r.s.gate = nil
	r.p.Forget("n1")
	if got := r.ready(t, imageB, "n1"); got["n1"] {
		t.Fatal("a forgotten node is ready")
	}
	r.settle(t, 1)
	if n := r.s.count("n1"); n != 3 {
		t.Errorf("%d preloads, want 3: the Ready after Forget sends at once", n)
	}
}

// Fail marks the node failed for the retry window and logs board_failed
// (TC-1230-32 proves it through the start path).
func TestPreloader_Fail(t *testing.T) {
	r := newPreloadRig(t)
	r.ready(t, imageA, "n1")
	r.settle(t, 1)
	r.p.Fail(context.Background(), "n1", "att-1", "network_policy_unavailable")
	if got := r.ready(t, imageA, "n1"); got["n1"] || r.s.count("n1") != 1 {
		t.Fatalf("a failed node: Ready %v, %d preloads", got, r.s.count("n1"))
	}
	ev := r.log.events("runnerpools.board_failed")
	if len(ev) != 1 || ev[0].Level != slog.LevelWarn {
		t.Fatalf("%d board_failed records", len(ev))
	}
	a := attrsOf(ev[0])
	if a["node_id"] != "n1" || a["attempt_id"] != "att-1" || a["refusal"] != "network_policy_unavailable" || a["retry_after"] == "" {
		t.Errorf("board_failed %v", a)
	}
	r.clock.advance(preloadRetryAfter)
	r.ready(t, imageA, "n1")
	r.settle(t, 1)
	if got := r.ready(t, imageA, "n1"); !got["n1"] || r.s.count("n1") != 2 {
		t.Errorf("after the window: Ready %v, %d preloads", got, r.s.count("n1"))
	}
}

// A preload that answers after its node was forgotten, or OK:false with no
// code, changes nothing it no longer owns.
func TestPreloader_StaleAnswer(t *testing.T) {
	r := newPreloadRig(t)
	r.s.gate = make(chan struct{})
	r.ready(t, imageA, "n1")
	<-r.s.started
	r.p.Forget("n1")
	r.s.gate <- struct{}{}
	r.settle(t, 1)
	r.p.mu.Lock()
	_, known := r.p.nodes["n1"]
	r.p.mu.Unlock()
	if known {
		t.Error("a forgotten node's late answer was recorded")
	}
	r.s.gate = nil
	r.s.answer = func(string) (proto.RunnerWorkerPreloadAck, error) { return proto.RunnerWorkerPreloadAck{}, nil }
	r.ready(t, imageA, "n2")
	r.settle(t, 1)
	if ev := r.log.events("runnerpools.preload_failed"); len(ev) != 1 || attrsOf(ev[0])["refusal"] != "refused" {
		t.Errorf("an OK:false with no code: %d records", len(ev))
	}
}
