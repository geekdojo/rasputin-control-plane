// Package history turns the sign-in history drain's events into audit
// records (geekdojo/geekdojo-brain#323; lifecycle.md §5.4, AR §4.3): each
// stored user event becomes its session-event class, and each admin event an
// identity-change joined to the api's own Admin API write that made it, when
// the api made it. Writes is the ring of those writes; Sink is the drain's
// record sink. Neither does I/O of its own nor logs: the Recorder logs a
// record it could not write.
package history

import (
	"context"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// DefaultSize is the ring's size: a bound on memory, not a clock. A write
// pushed out before its events are drained leaves them unattributed.
const DefaultSize = 1024

// Kind is what a write was made under.
type Kind string

// The kinds of write.
const (
	// KindJob is a write a Job's step made; Ref is the job id.
	KindJob Kind = "job"
	// KindRoute is a write a recorded route made outside any Job; Ref is
	// the request's correlation id.
	KindRoute Kind = "route"
	// KindAPI is a write the api made on its own (the marker writer, the
	// converger): no Job and no route.
	KindAPI Kind = "api"
)

// partialImport is the realm's partial import, under the realm: one write
// that stores an admin event per imported resource (the move's import,
// move/move.go), so it matches any admin event in its window.
const partialImport = "partialImport"

// Write is one of the api's Admin API writes: its path under the realm, when
// it began and ended (zero while it is open), and what it was made under.
type Write struct {
	Path  string
	Begin time.Time
	End   time.Time
	Ref   string
	Kind  Kind
}

// entry is a ring slot. A zero seq is empty.
type entry struct {
	w     Write
	seq   int
	begin int64
	end   int64 // -1 while open
}

// Writes is the fixed-size ring of the api's Admin API writes. It is safe for
// concurrent use.
type Writes struct {
	now func() time.Time

	mu   sync.Mutex
	ring []entry
	next int
}

// NewWrites is a ring of size entries over now, the host clock the identity
// service stamps its events with. A size below one is DefaultSize; a nil
// clock is time.Now.
func NewWrites(now func() time.Time, size int) *Writes {
	if size < 1 {
		size = DefaultSize
	}
	if now == nil {
		now = time.Now
	}
	return &Writes{now: now, ring: make([]entry, size)}
}

// Begin notes a write to path as open, at once, under ctx's job id, else its
// recorded request's ref, else the api's own. end(true) closes its window;
// end(false), for a write that failed, removes it. end may be called once.
func (w *Writes) Begin(ctx context.Context, path string) (end func(ok bool)) {
	wr := Write{Path: underRealm(path), Kind: KindAPI}
	if id := jobs.JobIDFromContext(ctx); id != "" {
		wr.Kind, wr.Ref = KindJob, id
	} else if req, ok := audit.RequestFrom(ctx); ok && req.Ref != "" {
		wr.Kind, wr.Ref = KindRoute, req.Ref
	}
	w.mu.Lock()
	wr.Begin = w.now()
	w.next++
	seq := w.next
	slot := (seq - 1) % len(w.ring)
	w.ring[slot] = entry{w: wr, seq: seq, begin: wr.Begin.UnixMilli(), end: -1}
	w.mu.Unlock()
	return func(ok bool) {
		w.mu.Lock()
		defer w.mu.Unlock()
		e := &w.ring[slot]
		if e.seq != seq {
			return // pushed out of the ring already
		}
		if !ok {
			*e = entry{}
			return
		}
		e.w.End = w.now()
		e.end = e.w.End.UnixMilli()
	}
}

// Match is the write that made an admin event on resourcePath stamped at:
// one that began at or before at and, once ended, ended at or after it (to
// the millisecond), whose path is resourcePath or a /-prefix of it, or is the
// partial import. Of several, the one that began latest wins.
func (w *Writes) Match(resourcePath string, at time.Time) (Write, bool) {
	ms := at.UnixMilli()
	w.mu.Lock()
	defer w.mu.Unlock()
	var best *entry
	for i := range w.ring {
		e := &w.ring[i]
		if e.seq == 0 || e.begin > ms || (e.end >= 0 && e.end < ms) || !pathMatches(e.w.Path, resourcePath) {
			continue
		}
		if best == nil || e.begin > best.begin || (e.begin == best.begin && e.seq > best.seq) {
			best = e
		}
	}
	if best == nil {
		return Write{}, false
	}
	return best.w, true
}

func pathMatches(write, resource string) bool {
	return write == partialImport || write == resource || strings.HasPrefix(resource, write+"/")
}

// underRealm is an Admin API path under its realm, with the query string
// cut: /admin/realms/<realm>/users/X?y=1 is users/X, and the realm itself
// is "" (a realm update's admin event has no resource path).
func underRealm(path string) string {
	path, _, _ = strings.Cut(path, "?")
	if p, err := url.PathUnescape(path); err == nil {
		path = p
	}
	rest, ok := strings.CutPrefix(path, "/admin/realms/")
	if !ok {
		return path
	}
	_, under, _ := strings.Cut(rest, "/")
	return strings.TrimSuffix(under, "/")
}
