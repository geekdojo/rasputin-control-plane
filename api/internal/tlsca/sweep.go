package tlsca

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// One renewal driver for every CA leaf the controlplane holds.
//
// Renewal is decided by a fact — the leaf's NotAfter is within renewWindow, or
// the spec it was minted for no longer describes the service — and the sweep
// that re-checks that fact is a safety net, not a schedule
// (design/principles.md). Nothing here decides anything from elapsed time; the
// tick only says how long a lapse can go unnoticed.
//
// Before this there were four drivers on four cadences, and the two leaves the
// controlplane serves itself were the two that were not actually covered:
//
//   - the api's own HTTPS leaf was minted at start and re-minted only when the
//     primary LAN address changed, so on a controlplane that neither restarted
//     nor moved, nothing renewed it;
//   - Headscale's leaf was ensured inside DockerSupervisor.Start, which is a
//     no-op while the container is running — and Headscale reads its
//     certificate at container start, so even a re-mint would not have reached
//     a client;
//   - per-app leaves had their own scheduler entry (apps.leaf_rotate);
//   - per-node collector leaves renewed as a side effect of the collector
//     reconcile's redeploy window.
//
// Now one entry fires LeafSweepKind. It renews every leaf the controlplane
// keeps on its own disk and calls that consumer's reload hook — because a
// renewed file is not a renewed service: each consumer picks its certificate
// up differently, and a mint nobody reloads is the same outage as no mint.
// The fan-outs that own a delivery contract of their own (the per-app leaves,
// which must reach a node before the on-disk copy advances) keep that contract
// and are driven from this one sweep.

// LeafSweepKind is the job kind of the sweep. Its value is a compatibility
// name: the job ledger holds rows under it, so it keeps the mesh prefix it was
// born with.
const LeafSweepKind = "mesh.leaf_sweep"

// DefaultLeafSweepInterval is the safety-net cadence. Leaves live a year and
// renew with renewWindow (60 days) left, so a daily re-check is ample and
// cheap: in a steady state it reads each leaf's NotAfter and does nothing.
const DefaultLeafSweepInterval = 24 * time.Hour

// LeafConsumer is one holder of a CA leaf the controlplane keeps in a
// directory of its own. Registered once; swept forever.
type LeafConsumer struct {
	// Name identifies the consumer in logs and in the job result. Unique.
	Name string
	// Dir is the directory MintLeafToDisk keeps the leaf in.
	Dir string
	// Spec is re-derived on every sweep rather than captured once, so a
	// service whose names moved (a new hostname, a new LAN address) is
	// re-minted by the same check that catches near-expiry. A consumer that
	// holds no leaf right now (RADIUS while it is disabled) returns
	// ErrLeafNotWanted, and the sweep passes it by without a word.
	Spec func() (LeafSpec, error)
	// Reload makes the consumer serve the leaf that is now on disk. Called
	// ONLY after a fresh leaf was minted — never on a sweep that found the
	// existing one still good, so a consumer that reloads by restarting
	// (Headscale) restarts on real drift and not on a tick. Optional: a
	// consumer that reads its leaf per use needs none.
	Reload func(ctx context.Context, paths LeafPaths) error
}

// ErrLeafNotWanted is a consumer's Spec answer while the service it belongs
// to is off: there is no leaf to keep, so the sweep neither mints nor counts
// it as failed, and logs nothing for it.
var ErrLeafNotWanted = errors.New("tlsca: the consumer wants no leaf now")

// LeafSweeper renews the leaves one CA signs that the controlplane holds.
type LeafSweeper struct {
	ca *CA

	// sweeping is held for the whole of a Sweep, so two sweeps of one
	// sweeper run one after the other: the startup sweep and the scheduled
	// one can both be in flight on a first boot, and the second must find
	// the leaves the first minted usable rather than mint and reload them
	// again (geekdojo/geekdojo-brain#977, F-977-03). It is ordering by a lock,
	// never by timing.
	sweeping sync.Mutex

	mu    sync.Mutex
	fixed []LeafConsumer
}

// NewLeafSweeper returns a sweeper for ca. A nil CA is allowed and makes every
// sweep a no-op — dev runs with no CA have no leaves to renew.
func NewLeafSweeper(ca *CA) *LeafSweeper { return &LeafSweeper{ca: ca} }

// Register adds a consumer whose leaf exists for the api's whole life.
func (s *LeafSweeper) Register(c LeafConsumer) error {
	if c.Name == "" || c.Dir == "" || c.Spec == nil {
		return errors.New("tlsca: LeafConsumer needs a Name, a Dir and a Spec")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, existing := range s.fixed {
		if existing.Name == c.Name {
			return fmt.Errorf("tlsca: leaf consumer %q is already registered", c.Name)
		}
	}
	s.fixed = append(s.fixed, c)
	return nil
}

// RegisteredNames returns the names of the fixed consumers registered so far,
// sorted. It exists so startup can CHECK its own wiring: every Register call
// sits inline in main(), where deleting one is invisible — the build passes,
// the tests pass, and that leaf simply stops being renewed until it expires.
// A name the caller expected and does not find here is that mistake, caught at
// boot instead of at NotAfter.
//
// A nil sweeper (one a configuration did not build, such as the identity
// CA's when that CA did not load) has registered nothing: nil.
func (s *LeafSweeper) RegisteredNames() []string {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	names := make([]string, 0, len(s.fixed))
	for _, c := range s.fixed {
		names = append(names, c.Name)
	}
	sort.Strings(names)
	return names
}

// LeafSweepReport is what one sweep did. It is the job's recorded result, so
// in a steady state it reads checked=N renewed=0 — the sweep working, not the
// sweep being idle.
type LeafSweepReport struct {
	Checked  int      `json:"checked"`
	Renewed  []string `json:"renewed,omitempty"`
	Reloaded []string `json:"reloaded,omitempty"`
	Failed   []string `json:"failed,omitempty"`
}

// merge is r with o's counts added and o's names appended, so one job report
// covers every sweeper it ran.
func (r LeafSweepReport) merge(o LeafSweepReport) LeafSweepReport {
	r.Checked += o.Checked
	r.Renewed = append(r.Renewed, o.Renewed...)
	r.Reloaded = append(r.Reloaded, o.Reloaded...)
	r.Failed = append(r.Failed, o.Failed...)
	return r
}

// Sweep re-checks every registered leaf and renews the ones whose fact has
// changed. It never fails as a whole: one consumer's error is recorded against
// that consumer and the rest are still swept, because a sweep that stops at
// the first problem leaves every later leaf unrenewed.
//
// logf receives one line per renewal and one per failure; it may be nil.
//
// Sweeps of one sweeper never overlap: a second call waits until the first
// returns, then re-checks every leaf, so it finds what the first minted
// usable and mints and reloads nothing twice.
func (s *LeafSweeper) Sweep(ctx context.Context, logf func(level, msg string)) LeafSweepReport {
	if logf == nil {
		logf = func(string, string) {}
	}
	var report LeafSweepReport
	if s.ca == nil {
		return report
	}
	s.sweeping.Lock()
	defer s.sweeping.Unlock()
	for _, c := range s.consumers() {
		if err := ctx.Err(); err != nil {
			return report
		}
		report.Checked++
		spec, err := c.Spec()
		if errors.Is(err, ErrLeafNotWanted) {
			continue
		}
		if err != nil {
			report.Failed = append(report.Failed, c.Name)
			logf("warn", fmt.Sprintf("leaf sweep: %s: spec: %v", c.Name, err))
			continue
		}
		paths := LeafPathsIn(c.Dir)
		// THE fact. LeafUsable is false when the leaf is missing,
		// unparseable, signed by another CA, minted for a different purpose,
		// no longer covers the spec's names, or has less than renewWindow
		// left. A true is a leaf that does not need touching.
		if s.ca.LeafUsable(paths, spec) {
			continue
		}
		if _, err := s.ca.MintLeafToDisk(c.Dir, spec); err != nil {
			report.Failed = append(report.Failed, c.Name)
			logf("warn", fmt.Sprintf("leaf sweep: %s: mint: %v", c.Name, err))
			continue
		}
		report.Renewed = append(report.Renewed, c.Name)
		logf("info", fmt.Sprintf("leaf sweep: %s: minted a fresh leaf", c.Name))
		if c.Reload == nil {
			continue
		}
		if err := c.Reload(ctx, paths); err != nil {
			report.Failed = append(report.Failed, c.Name)
			logf("warn", fmt.Sprintf("leaf sweep: %s: reload: %v (the fresh leaf is on disk and reloads on the next sweep or restart)", c.Name, err))
			continue
		}
		report.Reloaded = append(report.Reloaded, c.Name)
	}
	return report
}

// consumers is the registered set, copied under the lock so a sweep does not
// hold it while it mints.
func (s *LeafSweeper) consumers() []LeafConsumer {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]LeafConsumer(nil), s.fixed...)
}

// LeafPathsIn names the leaf files inside dir. One place, so a sweep asking
// "does this need renewing?" and MintLeafToDisk writing the answer can never
// look at different files.
func LeafPathsIn(dir string) LeafPaths {
	return LeafPaths{
		CertPath:  filepath.Join(dir, "leaf.pem"),
		KeyPath:   filepath.Join(dir, "leaf.key"),
		PKCS8Path: filepath.Join(dir, "leaf.pk8"),
	}
}

// LeafSweepDeps is what the workflow needs.
type LeafSweepDeps struct {
	// Sweepers renew the leaves the controlplane holds directly, one sweeper
	// per CA: a sweeper is bound to the CA that signs its leaves, so the
	// controlplane CA's leaves and the store CA's leaves have one each
	// (geekdojo/geekdojo-brain#758). They run in turn, under this one job and
	// its one schedule entry, and their reports are merged. A nil entry is
	// skipped, so a sweeper that a configuration does not build (the store's,
	// when no store is selected) needs no special case at the call site.
	Sweepers []*LeafSweeper
	// FanOut are the leaf lifecycles that own a delivery contract of their
	// own — the per-app leaves, which must be accepted by a node before the
	// on-disk copy advances past what that node holds. They keep that
	// contract; this sweep is what drives them, so there is one driver.
	// Each runs after the direct sweep and reports its own outcome.
	FanOut []LeafFanOut
}

// LeafFanOut is one delegated leaf lifecycle.
type LeafFanOut struct {
	Name string
	Run  func(sc *jobs.StepCtx) error
}

// LeafSweepWorkflow is the one renewal driver (§7.1). Its single step is the
// sweep; per-consumer problems are recorded, not fatal, so one broken consumer
// cannot stop the others from renewing.
func LeafSweepWorkflow(deps LeafSweepDeps) jobs.Workflow {
	return jobs.Workflow{
		Kind: LeafSweepKind,
		Steps: []jobs.WorkflowStep{
			{Name: "sweep", Timeout: 5 * time.Minute, Do: leafSweepStep(deps)},
		},
	}
}

func leafSweepStep(deps LeafSweepDeps) jobs.DoFn {
	return func(sc *jobs.StepCtx) (json.RawMessage, error) {
		report := LeafSweepReport{}
		for _, sw := range deps.Sweepers {
			if sw == nil {
				continue
			}
			report = report.merge(sw.Sweep(sc.Ctx, sc.Log))
		}
		for _, f := range deps.FanOut {
			if f.Run == nil {
				continue
			}
			if err := f.Run(sc); err != nil {
				report.Failed = append(report.Failed, f.Name)
				sc.Log("warn", fmt.Sprintf("leaf sweep: %s: %v", f.Name, err))
			}
		}
		sc.Log("info", fmt.Sprintf("leaf sweep: checked=%d renewed=%d reloaded=%d failed=%d",
			report.Checked, len(report.Renewed), len(report.Reloaded), len(report.Failed)))
		return json.Marshal(report)
	}
}
