package api

import (
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/breakglass"
)

// Route rules (geekdojo/geekdojo-brain#1002, #1285; capabilities.md §1.4).
//
// Every session route is registered through gate with a routeRule naming
// the operation it needs: the value gate records is the value the router
// enforces, so there is no second list to drift from it. The router
// authenticates (RequireSession) and declares what the route needs; authz
// decides (Set.HasOp, Set.PermitsKindRoute). No handler decides access.

// ruleKind is what a routeRule checks. The zero value is no rule and is
// refused.
type ruleKind int

const (
	ruleNone ruleKind = iota
	// ruleNeed checks the one operation the route declares.
	ruleNeed
	// ruleJob checks the route floor of the kinds the route submits: any one
	// passing is enough, and the runner decides the exact kind.
	ruleJob
	// ruleAnyJob is POST /api/jobs and POST /api/accounts/jobs: the request
	// names its own kind, so the router checks jobs.submit and the runner
	// decides the kind.
	ruleAnyJob
)

// routeRule is what a session route needs before its handler runs: the
// operations it declares (one, but for the compose route's three kinds) and,
// for a Job route, the kinds it submits. A repair rule is a break-glass
// repair session's route (geekdojo/geekdojo-brain#321): gate wraps it in
// RequireRepair instead of RequireSession, and authorize reads the repair
// session's operations (repair only).
type routeRule struct {
	kind   ruleKind
	ops    []authz.Operation
	kinds  []string
	repair bool
	// marker is how the audit record records the route besides its
	// operation (audit_gate.go, geekdojo/geekdojo-brain#322).
	marker routeMarker
}

// needs is a route that needs the operation name names. A name the table
// does not hold is 0, which check refuses to everyone (ERR-CLOSED).
func needs(name string) routeRule {
	return routeRule{kind: ruleNeed, ops: []authz.Operation{authz.OperationNamed(name)}}
}

// job is a route that submits jobs of kinds. It declares each kind's
// operation (authz.KindOperation), and its floor passes when any kind's
// does (authz.Set.PermitsKindRoute); the runner still decides each job.
func job(kinds ...string) routeRule {
	ops := make([]authz.Operation, 0, len(kinds))
	for _, k := range kinds {
		ops = append(ops, authz.KindOperation(k))
	}
	return routeRule{kind: ruleJob, ops: ops, kinds: kinds}
}

// opJobsSubmit is what POST /api/jobs and POST /api/accounts/jobs declare.
var opJobsSubmit = authz.OperationNamed("jobs.submit")

// anyJob is a route whose kind is the request's own: it declares
// jobs.submit, and the runner decides the kind.
func anyJob() routeRule {
	return routeRule{kind: ruleAnyJob, ops: []authz.Operation{opJobsSubmit}}
}

// opRepair is what a repair session's routes declare.
var opRepair = authz.OperationNamed("repair")

// repairNeeds is a repair session's route: it declares repair.
func repairNeeds() routeRule {
	return routeRule{kind: ruleNeed, ops: []authz.Operation{opRepair}, repair: true}
}

// repairJob is a repair session's route that submits jobs of kinds. It
// declares repair, and its floor is repair; the runner still decides each
// job on the repair session.
func repairJob(kinds ...string) routeRule {
	return routeRule{kind: ruleJob, ops: []authz.Operation{opRepair}, kinds: kinds, repair: true}
}

// label is the rule as text, for the refusal record's need field and the
// route table test: op:<name>, job:<k1>,<k2>, anyjob, or none, and repair:
// before it for a repair rule.
func (r routeRule) label() string {
	if r.repair {
		return "repair:" + routeRule{kind: r.kind, ops: r.ops, kinds: r.kinds}.label()
	}
	switch r.kind {
	case ruleNeed:
		if len(r.ops) == 1 && r.ops[0].Name() != "" {
			return "op:" + r.ops[0].Name()
		}
	case ruleJob:
		return "job:" + strings.Join(r.kinds, ",")
	case ruleAnyJob:
		return "anyjob"
	}
	return "none"
}

// errRouteNotPermitted is a refusal that is not a Job kind's.
var errRouteNotPermitted = errors.New("api: route not permitted")

// declared reports whether r declares at least one operation and none is 0.
func (r routeRule) declared() bool {
	return len(r.ops) > 0 && !slices.Contains(r.ops, 0)
}

// check decides caps against r: nil, a *authz.KindRefusal for a Job route
// whose floor refuses, or errRouteNotPermitted. The zero rule, a rule that
// declares no operation or an operation of 0, and a Job rule with no kinds
// are refused (ERR-CLOSED).
func (r routeRule) check(caps authz.Set) error {
	if !r.declared() {
		return errRouteNotPermitted
	}
	switch {
	case r.repair, r.kind == ruleNeed, r.kind == ruleAnyJob:
		// A repair rule's floor is the repair it declares, its Job rule's
		// included; the runner decides each job on the repair session.
		if !slices.ContainsFunc(r.ops, func(o authz.Operation) bool { return !caps.HasOp(o) }) {
			return nil
		}
	case r.kind == ruleJob:
		if len(r.kinds) == 0 {
			return errRouteNotPermitted
		}
		var first error
		for _, k := range r.kinds {
			err := caps.PermitsKindRoute(k)
			if err == nil {
				return nil
			}
			if first == nil {
				first = err
			}
		}
		return first
	}
	return errRouteNotPermitted
}

// codeRouteNotPermittedMsg is the sentence a route refusal answers with.
const codeRouteNotPermittedMsg = "You don't have permission to do this."

// codeNoRoleMsg is the sentence a route refusal answers a person who holds
// no console role yet with: every account after the first starts with none
// (geekdojo/geekdojo-brain#990).
const codeNoRoleMsg = "An administrator needs to give you access."

// roleless reports whether caps holds no operation a role may carry: the
// person has no console role yet, whatever names their roles carry.
func roleless(caps authz.Set) bool { return !caps.HoldsAssignable() }

// gate registers h at pattern behind the session and rule, and records rule
// on mux. It is the only way a session route is registered. A repair rule's
// session is the repair session (RequireRepair); every other route's is the
// console session, and a request carrying a live repair session is refused
// before it (refuseRepair). Every console route is behind the control lock
// (auth.Service.ControlLock) unless unlocked says otherwise, so a rule with
// no operation, or any operation without the read or self flag, locks
// (ERR-CLOSED; geekdojo/geekdojo-brain#1020, identity-authz §5.2).
func (s *Server) gate(mux *routeMux, pattern string, rule routeRule, h http.Handler) {
	if rule.repair {
		mux.HandleRule(pattern, rule, s.RequireRepair(s.authorize(rule, h)))
		return
	}
	inner := s.authorize(rule, h)
	if !rule.unlocked() {
		inner = s.auth.ControlLock(inner)
	}
	mux.HandleRule(pattern, rule, s.refuseRepair(s.auth.RequireSession(inner)))
}

// unlocked reports whether the control lock leaves rule's routes alone
// (capabilities.md §1.4): a repair session's, which has its own gate, and a
// rule whose every operation carries the read or the self flag. A rule with
// no operation, or an operation of 0, is locked.
func (r routeRule) unlocked() bool {
	if r.repair {
		return true
	}
	return r.declared() && !slices.ContainsFunc(r.ops, func(o authz.Operation) bool {
		read, self := authz.OperationFlags(o)
		return !read && !self
	})
}

// authorize runs next only when the session's principal meets rule. A
// request with no principal holds nothing. A Job route's refusal answers as
// the runner would (403 "job_" + code, the kind table's sentence, as
// refusedSubmit answers); any other is 403 route_not_permitted. Either way
// one WARN refusal record is written under the correlation id, with the
// route pattern and the rule's label as need, and never the path, the body or
// the person.
//
// It mints the request's one correlation id, and the audit record takes the
// refusal, or the request rule records (serveRecorded), under it
// (geekdojo/geekdojo-brain#322).
func (s *Server) authorize(rule routeRule, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r, base := s.gateRecord(r, rule)
		var caps authz.Set
		msg := codeRouteNotPermittedMsg
		if rule.repair {
			if sess, ok := breakglass.SessionFrom(r.Context()); ok {
				caps = sess.Capabilities()
			}
		} else if p, ok := auth.PrincipalFrom(r.Context()); ok {
			caps = p.Capabilities()
			if roleless(caps) {
				msg = codeNoRoleMsg
			}
		}
		err := rule.check(caps)
		if err == nil {
			s.serveRecorded(w, r, rule, base, next)
			return
		}
		s.recordRefused(r, base)
		need := slog.String("need", rule.label())
		kinds := strings.Join(rule.kinds, ",")
		if kr := (*authz.KindRefusal)(nil); errors.As(err, &kr) {
			// A Job route's floor answers as the runner would, and its
			// record names the rule, as a route refusal's does.
			s.writeCodedError(w, r, http.StatusForbidden, "job_"+kr.Code, kr.Sentence, slog.String("kind", kinds), need)
			return
		}
		if s.refusedSubmit(w, r, kinds, err) {
			return
		}
		s.writeCodedError(w, r, http.StatusForbidden, codeRouteNotPermitted, msg, need)
	})
}
