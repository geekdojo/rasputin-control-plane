package main

import (
	"context"
	"log/slog"

	apipkg "github.com/geekdojo/rasputin-control-plane/api/internal/api"
	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/history"
)

// The session-event audit history's wiring (geekdojo/geekdojo-brain#323):
// the drain's record sink over the audit Recorder and the ring of the api's
// writes, and the read routes' reader, which drains the history before it
// reads, so opening the activity view shows what that open drained.

// historySink is the drain's record sink over rec and writes; nil, with one
// ERROR record, when it cannot be built (a nil collaborator), so the drain
// still feeds its other sinks.
func historySink(ctx context.Context, rec history.Recorder, writes *history.Writes, log *slog.Logger) events.RecordSink {
	var w history.WriteMatcher
	if writes != nil {
		w = writes
	}
	s, err := history.NewSink(history.SinkDeps{Recorder: rec, Writes: w})
	if err != nil {
		log.ErrorContext(ctx, "sign-in history record sink not built", "component", "identity", "err", err.Error())
		return nil
	}
	return s
}

// passWaiter is the drain as the read waits on it (*events.Drainer).
type passWaiter interface {
	Pass() uint64
	MarkDirty()
	WaitPass(ctx context.Context, n uint64) error
}

// drainer is the bound drain, or nil before start binds it.
func (e *identityEvents) passWaiter() passWaiter {
	if d := e.drainer.Load(); d != nil {
		return d
	}
	return nil
}

// historyReader is the read routes' reader: inner itself outside keycloak (a
// nil ev), else one that drains first (dirtyingReader).
func historyReader(inner apipkg.AuditReader, ev *identityEvents) apipkg.AuditReader {
	if ev == nil {
		return inner
	}
	return dirtyingReader{inner: inner, drain: ev.passWaiter}
}

// dirtyingReader marks the drain dirty, waits for the pass that mark runs,
// bounded by the request's context, and then reads: opening the activity
// view is the fact that drains it. Before the drain is bound it just reads.
// The pass's own failure is history-behind, never the read's.
type dirtyingReader struct {
	inner apipkg.AuditReader
	drain func() passWaiter
}

// List drains, then reads inner.
func (r dirtyingReader) List(ctx context.Context, rd audit.Reader, q audit.Query) (audit.Page, error) {
	if d := r.drain(); d != nil {
		n := d.Pass()
		d.MarkDirty()
		_ = d.WaitPass(ctx, n+1) // a ctx that ended fails the read below
	}
	return r.inner.List(ctx, rd, q)
}
