package api

import (
	"context"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/geekdojo/rasputin-control-plane/api/internal/api/door/policy"
	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/httpstatus"
)

// The route gate's feed of the audit record (geekdojo/geekdojo-brain#322;
// audit-record.md §4.2 (b)). gate is the only way a session route is
// registered, so it is the one place routes are recorded:
//
//   - every refusal of every rule, whatever its class or marker;
//   - every request that is not GET or HEAD under a needs rule whose
//     operation carries no read flag (what was class control or self before
//     geekdojo/geekdojo-brain#1285), unless the rule is marked
//     self-recorded: started before the handler, the outcome after it;
//   - every request under a rule marked recorded-read.
//
// Job rules are recorded by the runner, which sees the Job.

// AuditRecorder writes one audit record (*audit.Recorder).
type AuditRecorder interface {
	Record(ctx context.Context, r audit.Record) error
}

// routeMarker is how a rule's route is recorded besides its operation.
type routeMarker int

const (
	// markerNone: recorded by its operation's flags.
	markerNone routeMarker = iota
	// markerRecordedRead: a read that is recorded (a key reveal, a console).
	markerRecordedRead
	// markerSelfRecorded: the route's only change is recorded by the service
	// it calls, so the gate records only its refusals.
	markerSelfRecorded
)

// recordedRead marks r a recorded read.
func (r routeRule) recordedRead() routeRule {
	r.marker = markerRecordedRead
	return r
}

// selfRecorded marks r self-recorded.
func (r routeRule) selfRecorded() routeRule {
	r.marker = markerSelfRecorded
	return r
}

// records reports whether a request with method under r gets a started
// record and an outcome.
func (r routeRule) records(method string) bool {
	if r.marker == markerRecordedRead {
		return true
	}
	if r.marker == markerSelfRecorded || r.kind != ruleNeed || method == http.MethodGet || method == http.MethodHead {
		return false
	}
	return slices.ContainsFunc(r.ops, func(o authz.Operation) bool {
		read, _ := authz.OperationFlags(o)
		return !read
	})
}

// passesAsSelf reports whether r is a needs rule of a console route whose
// operation carries the self flag: one every account holds, acting on the
// caller's own account (what was class self before #1285).
func (r routeRule) passesAsSelf() bool {
	if r.repair || r.kind != ruleNeed || len(r.ops) != 1 {
		return false
	}
	_, self := authz.OperationFlags(r.ops[0])
	return self
}

// auditCapability is what a request that passed r passed under: self for a
// self-flag operation, which the Recorder's budget rule reads as personal,
// and the operation's name otherwise.
func (r routeRule) auditCapability() string {
	if r.passesAsSelf() {
		return audit.CapabilitySelf
	}
	if len(r.ops) == 1 {
		return r.ops[0].Name()
	}
	return ""
}

// codeAuditUnavailable: the audit record could not take the record an action
// needs first, so the action was not made, or the history could not be read.
const (
	codeAuditUnavailable     = "audit_unavailable"
	msgAuditWriteUnavailable = "Rasputin couldn't record this change, so it wasn't made. Try again."
	msgAuditReadUnavailable  = "Rasputin can't read the history right now. Try again."
)

// gateRecord starts the request's records: it mints the request's one
// correlation id into its context (audit.WithRequest), so the runner and every
// coded error answer under it, and returns the request and the record every
// one of its records shares.
func (s *Server) gateRecord(r *http.Request, rule routeRule) (*http.Request, audit.Record) {
	req := audit.Request{Ref: s.newCorrelationID()}
	if src, ok := requestSource(r); ok {
		req.Source = src
	}
	base := audit.Record{Class: audit.ClassRoute, Action: r.Pattern, Ref: req.Ref}
	if rule.repair {
		base.Actor = audit.ActorBreakGlass
	} else {
		req.Via = policy.ConsoleClient
		if p, ok := auth.PrincipalFrom(r.Context()); ok {
			base.Actor = p.Sub
			if rule.passesAsSelf() {
				base.Subject = p.Sub
			}
		}
	}
	base.Via, base.Source = req.Via, req.Source
	base.TargetKind, base.TargetID = firstWildcard(r)
	return r.WithContext(audit.WithRequest(r.Context(), req)), base
}

// firstWildcard is the name and value of the first wildcard in the pattern r
// matched, or nothing. The Recorder bounds the value.
func firstWildcard(r *http.Request) (string, string) {
	open := strings.IndexByte(r.Pattern, '{')
	if open < 0 {
		return "", ""
	}
	end := strings.IndexByte(r.Pattern[open:], '}')
	if end < 0 {
		return "", ""
	}
	name := strings.TrimSuffix(r.Pattern[open+1:open+end], "...")
	if v := r.PathValue(name); v != "" {
		return name, v
	}
	return "", ""
}

// recordRefused records the gate's refusal, best effort: the refusal is the
// answer whatever the record does, and the Recorder logs a failure.
func (s *Server) recordRefused(r *http.Request, base audit.Record) {
	base.ID, base.Outcome = "req:"+base.Ref+":refused", audit.OutcomeRefused
	_ = s.rec.Record(r.Context(), base) // best effort; the Recorder logged a failure
}

// serveRecorded serves next behind rule's records. A request rule does not
// record is served as is. A WebSocket route records opened before the
// handler, and so before the socket is accepted, and closed when the handler
// returns; it is not wrapped. Any other records started before the handler
// and its outcome by the status it answered: succeeded below 400, failed
// otherwise. A started or opened record that cannot be written answers 503
// audit_unavailable and the handler never runs (ERR-CLOSED).
func (s *Server) serveRecorded(w http.ResponseWriter, r *http.Request, rule routeRule, base audit.Record, next http.Handler) {
	if !rule.records(r.Method) {
		next.ServeHTTP(w, r)
		return
	}
	base.Capability = rule.auditCapability()
	first := base
	ws := strings.HasPrefix(r.Pattern, "GET /ws/")
	if ws {
		first.ID, first.Outcome = "req:"+base.Ref+":opened", audit.OutcomeOpened
	} else {
		first.ID, first.Outcome = "req:"+base.Ref+":started", audit.OutcomeStarted
	}
	if err := s.rec.Record(r.Context(), first); err != nil {
		s.log.LogAttrs(r.Context(), slog.LevelError, "api: action refused: the audit record is unavailable",
			slog.String("correlation_id", base.Ref), slog.String("action", r.Pattern), slog.String("err", err.Error()))
		writeCodedBody(w, http.StatusServiceUnavailable, codeAuditUnavailable, msgAuditWriteUnavailable, base.Ref)
		return
	}
	// The outcome is written after the handler, whether or not the client is
	// still there.
	ctx := context.WithoutCancel(r.Context())
	last := base
	last.Follows = first.ID
	if ws {
		next.ServeHTTP(w, r)
		last.ID, last.Outcome = "req:"+base.Ref+":closed", audit.OutcomeClosed
		_ = s.rec.Record(ctx, last) // best effort; the Recorder logged a failure
		return
	}
	sw := httpstatus.Wrap(w)
	next.ServeHTTP(sw, r)
	last.ID, last.Outcome = "req:"+base.Ref+":outcome", audit.OutcomeSucceeded
	if sw.Status() >= http.StatusBadRequest {
		last.Outcome = audit.OutcomeFailed
	}
	last.Detail = audit.RouteDetail{Status: sw.Status()}
	_ = s.rec.Record(ctx, last) // best effort; the Recorder logged a failure
}

// correlationID is the request's correlation id: the one the gate minted
// into its context, else a new one.
func (s *Server) correlationID(r *http.Request) string {
	if req, ok := audit.RequestFrom(r.Context()); ok && req.Ref != "" {
		return req.Ref
	}
	return s.newCorrelationID()
}
