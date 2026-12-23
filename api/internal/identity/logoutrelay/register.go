package logoutrelay

import (
	"sync"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
)

// handle is one relay job's fact: the app it tells, closed with its result
// when the job reaches a terminal state.
type handle struct {
	target   string
	done     chan struct{}
	result   accounts.Result
	recorded bool
}

// entry is the relays attributed to one person during one revocation job.
type entry struct {
	jobID  string
	relays []*handle
}

// Register is the in-memory record of which revocation job each relay
// belongs to. It holds one entry per person, so it is bounded by the number
// of accounts, and one handle per relay job in flight. A restart drops it
// whole, which is right: the runner fails every job in flight at a restart.
// It is safe for concurrent use.
type Register struct {
	mu       sync.Mutex
	bySub    map[string]*entry
	inflight map[string]*handle
}

// NewRegister returns an empty Register.
func NewRegister() *Register {
	return &Register{bySub: map[string]*entry{}, inflight: map[string]*handle{}}
}

// open starts sub's entry for the revocation job jobID. It is idempotent for
// the same job, so the relays one step attributes survive the next step's
// session end (F-1029-01); a different job replaces the entry.
func (g *Register) open(sub, jobID string) {
	if sub == "" || jobID == "" {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if e, ok := g.bySub[sub]; ok && e.jobID == jobID {
		return
	}
	g.bySub[sub] = &entry{jobID: jobID}
}

// attribute creates relayJob's handle, telling target, and adds it to sub's
// open entry, if there is one.
func (g *Register) attribute(sub, relayJob, target string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	h := &handle{target: target, done: make(chan struct{})}
	g.inflight[relayJob] = h
	if e, ok := g.bySub[sub]; ok && sub != "" {
		e.relays = append(e.relays, h)
	}
}

// record sets relayJob's result before its job ends.
func (g *Register) record(relayJob string, res accounts.Result) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if h, ok := g.inflight[relayJob]; ok {
		h.result, h.recorded = res, true
	}
}

// finish closes relayJob's handle with the result its step recorded, or res
// when it recorded none. A job with no handle is nothing to do.
func (g *Register) finish(relayJob string, res accounts.Result) {
	g.mu.Lock()
	defer g.mu.Unlock()
	h, ok := g.inflight[relayJob]
	if !ok {
		return
	}
	delete(g.inflight, relayJob)
	if !h.recorded {
		h.result = res
	}
	close(h.done)
}

// take removes and returns sub's entry, only when it is jobID's.
func (g *Register) take(sub, jobID string) (*entry, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	e, ok := g.bySub[sub]
	if !ok || e.jobID != jobID || jobID == "" {
		return nil, false
	}
	delete(g.bySub, sub)
	return e, true
}
