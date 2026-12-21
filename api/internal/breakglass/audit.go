package breakglass

import (
	"context"
	"net/netip"
	"strconv"

	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
)

// Break-glass's feed of the audit record (geekdojo/geekdojo-brain#322;
// audit-record.md §4.2 (c)): a code's issue, its redemption, each wrong code
// the service counts, and the session's end at each of its four facts, all
// under actor break-glass. Every write is best effort (AR §4.4): a broken
// record must not switch the last resort off, so a failure is logged by the
// Recorder and the code or session still stands.

// Recorder writes one audit record (*audit.Recorder).
type Recorder interface {
	Record(ctx context.Context, r audit.Record) error
}

// The actions break-glass records.
const (
	actionIssue   = "breakglass.issue"
	actionRedeem  = "breakglass.redeem"
	actionSession = "breakglass.session"
)

// record writes rec under actor break-glass, best effort.
func (s *Service) record(ctx context.Context, rec audit.Record) {
	rec.Class, rec.Actor = audit.ClassBreakGlass, audit.ActorBreakGlass
	_ = s.d.Audit.Record(ctx, rec) // best effort (AR §4.4); the Recorder logged a failure
}

// recordIssued records the code codeID's issue.
func (s *Service) recordIssued(ctx context.Context, codeID string) {
	s.record(ctx, audit.Record{ID: "bg:" + codeID + ":issued", Outcome: audit.OutcomeSucceeded,
		Action: actionIssue, Ref: codeID})
}

// recordWrong records the n-th wrong code typed for code codeID, from source.
func (s *Service) recordWrong(ctx context.Context, codeID string, source netip.Addr, n int) {
	s.record(ctx, audit.Record{ID: "bg:" + codeID + ":wrong:" + strconv.Itoa(n),
		Outcome: audit.OutcomeRefused, Action: actionRedeem, Ref: codeID, Source: source})
}

// recordOpened records code codeID's redemption, which opened session
// sessID from source.
func (s *Service) recordOpened(ctx context.Context, codeID, sessID string, source netip.Addr) {
	s.record(ctx, audit.Record{ID: "bg:" + sessID + ":opened", Outcome: audit.OutcomeOpened,
		Action: actionRedeem, Ref: sessID, Source: source, TargetKind: "code", TargetID: codeID})
}

// recordClosed records session sessID's end for reason.
func (s *Service) recordClosed(ctx context.Context, sessID, reason string) {
	s.record(ctx, audit.Record{ID: "bg:" + sessID + ":closed", Outcome: audit.OutcomeClosed,
		Action: actionSession, Ref: sessID, Detail: audit.BreakGlassDetail{Reason: reason}})
}
