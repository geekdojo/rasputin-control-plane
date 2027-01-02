package runnerpools

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// The preload's figures (geekdojo/geekdojo-brain#1230).
const (
	// preloadWave is how many preloads run across the cluster at once.
	preloadWave = 2
	// preloadMinFreeDisk is the free space a board must have before it pulls
	// the runner and proxy images.
	preloadMinFreeDisk = 4 << 30
	// preloadRetryAfter is how long a failed board waits before it is
	// preloaded again.
	preloadRetryAfter = 15 * time.Minute
)

// PreloadSender sends one preload to a node's agent (*runnerstart.Service).
type PreloadSender interface {
	Preload(ctx context.Context, nodeID string, cmd proto.RunnerWorkerPreloadCmd) (proto.RunnerWorkerPreloadAck, error)
}

// PreloaderDeps is everything a Preloader needs; every field is required.
// Ctx is the api's lifetime, which the preloads run under.
type PreloaderDeps struct {
	Sender PreloadSender
	Ctx    context.Context
	Now    func() time.Time
	Log    *slog.Logger
}

// preloadState is where one node's preload is.
type preloadState int

const (
	preloadQueued preloadState = iota
	preloadRunning
	preloadReady
	preloadFailed
)

// nodePreload is what is known of one node: the image its last preload was
// for, and where that preload is. failedAt is set in preloadFailed.
type nodePreload struct {
	node     string
	image    proto.RunnerWorkerImage
	state    preloadState
	failedAt time.Time
}

// Preloader is the real WorkerPath: a board is ready for an image only once
// its agent verified that image and the proxy image on it. Ready answers from
// memory and queues a preload for every other node, at most preloadWave at
// once; a failed node is preloaded again no sooner than preloadRetryAfter,
// and only when a later Ready asks for it.
type Preloader struct {
	d       PreloaderDeps
	mu      sync.Mutex
	nodes   map[string]*nodePreload
	queue   []*nodePreload
	running int
	seq     uint64
	// warned is the node, digest and code triples already logged as failed.
	warned map[string]bool
	// afterRun runs after each preload's answer is recorded and logged; nil
	// except in the tests, which wait on it rather than on a timer.
	afterRun func(node string)
}

var _ WorkerPath = (*Preloader)(nil)

// NewPreloader refuses a PreloaderDeps with a nil field.
func NewPreloader(d PreloaderDeps) (*Preloader, error) {
	if d.Sender == nil || d.Ctx == nil || d.Now == nil || d.Log == nil {
		return nil, errors.New("runnerpools: NewPreloader: every dependency is required")
	}
	return &Preloader{d: d, nodes: map[string]*nodePreload{}, warned: map[string]bool{}}, nil
}

// Ready is the nodes whose last preload of image the agent verified. It
// never waits and never fails: a node it cannot vouch for is not ready
// (ERR-CLOSED), and is queued for a preload unless one is under way or it
// failed within preloadRetryAfter.
func (p *Preloader) Ready(_ context.Context, image proto.RunnerWorkerImage, nodes []string) (map[string]bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.d.Now()
	ready := map[string]bool{}
	for _, n := range nodes {
		e := p.nodes[n]
		switch {
		case e != nil && e.state == preloadFailed && now.Before(e.failedAt.Add(preloadRetryAfter)):
		case e != nil && e.image == image && e.state == preloadReady:
			ready[n] = true
		case e != nil && e.image == image && (e.state == preloadQueued || e.state == preloadRunning):
		default:
			e = &nodePreload{node: n, image: image, state: preloadQueued}
			p.nodes[n] = e
			p.queue = append(p.queue, e)
		}
	}
	p.launchLocked()
	return ready, nil
}

// Forget drops node's mark, so the next Ready preloads it at once.
func (p *Preloader) Forget(node string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.nodes, node)
}

// Fail marks node failed now: it is not ready for preloadRetryAfter, and is
// preloaded again after that.
func (p *Preloader) Fail(ctx context.Context, node, attemptID, refusal string) {
	now := p.d.Now()
	p.mu.Lock()
	image := proto.RunnerWorkerImage{}
	if e := p.nodes[node]; e != nil {
		image = e.image
	}
	p.nodes[node] = &nodePreload{node: node, image: image, state: preloadFailed, failedAt: now}
	p.mu.Unlock()
	p.d.Log.LogAttrs(ctx, slog.LevelWarn, "a board refused a runner start, so it is not reserved again until its retry time",
		slog.String("component", "runnerpools"),
		slog.String("event", "runnerpools.board_failed"),
		slog.String("node_id", node),
		slog.String("attempt_id", attemptID),
		slog.String("refusal", refusal),
		slog.Time("retry_after", now.Add(preloadRetryAfter)))
}

// launchLocked starts queued preloads while fewer than preloadWave run. A
// queued entry that was forgotten or replaced is dropped.
func (p *Preloader) launchLocked() {
	for p.running < preloadWave && len(p.queue) > 0 {
		e := p.queue[0]
		p.queue = p.queue[1:]
		if p.nodes[e.node] != e || e.state != preloadQueued {
			continue
		}
		e.state = preloadRunning
		p.running++
		p.seq++
		cmd := proto.RunnerWorkerPreloadCmd{
			Version: proto.RunnerWorkerOpVersion, NodeID: e.node,
			CorrelationID:    fmt.Sprintf("preload-%d-%d", p.d.Now().UnixMilli(), p.seq),
			Image:            e.image,
			MinFreeDiskBytes: preloadMinFreeDisk,
		}
		go p.run(e, cmd)
	}
}

// run sends one preload and records its answer, if e is still the node's
// entry.
func (p *Preloader) run(e *nodePreload, cmd proto.RunnerWorkerPreloadCmd) {
	ctx, cancel := context.WithTimeout(p.d.Ctx, proto.AppDeployRPCFor(0))
	ack, err := p.d.Sender.Preload(ctx, e.node, cmd)
	cancel()
	code := ""
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		code = "timeout"
	case err != nil:
		code = CodeAgentUnavailable
	case !ack.OK && ack.Refusal != "":
		code = string(ack.Refusal)
	case !ack.OK:
		code = "refused"
	}
	now := p.d.Now()
	p.mu.Lock()
	p.running--
	current := p.nodes[e.node] == e
	warn := false
	if current {
		if code == "" {
			e.state = preloadReady
		} else {
			e.state, e.failedAt = preloadFailed, now
			key := e.node + "\x00" + e.image.Digest + "\x00" + code
			warn = !p.warned[key]
			p.warned[key] = true
		}
	}
	p.launchLocked()
	p.mu.Unlock()
	switch {
	case current && code == "":
		p.d.Log.LogAttrs(p.d.Ctx, slog.LevelInfo, "the runner image is preloaded on a board",
			slog.String("component", "runnerpools"),
			slog.String("event", "runnerpools.image_preloaded"),
			slog.String("node_id", e.node),
			slog.String("digest", e.image.Digest))
	case warn:
		p.d.Log.LogAttrs(p.d.Ctx, slog.LevelWarn, "the runner image could not be preloaded on a board",
			slog.String("component", "runnerpools"),
			slog.String("event", "runnerpools.preload_failed"),
			slog.String("node_id", e.node),
			slog.String("digest", e.image.Digest),
			slog.String("refusal", code),
			slog.String("correlation_id", cmd.CorrelationID))
	}
	if p.afterRun != nil {
		p.afterRun(e.node)
	}
}
