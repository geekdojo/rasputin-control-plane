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

// Route classes (geekdojo/geekdojo-brain#1002; identity-authz.md §3.2).
//
// Every session route is registered through gate with a routeRule: the value
// gate records is the value the router enforces, so there is no second list
// to drift from it. The router authenticates (RequireSession) and declares
// what the route needs; authz decides (Set.Permits, Set.PermitsKindRoute).
// No handler decides access.

// ruleKind is what a routeRule checks. The zero value is no rule and is
// refused.
type ruleKind int

const (
	ruleNone ruleKind = iota
	// ruleNeed checks a Requirement: view, control under a capability, or
	// self.
	ruleNeed
	// ruleJob checks the route floor of every kind the route submits.
	ruleJob
	// ruleAnyJob is POST /api/jobs: the request names its own kind, so the
	// router checks Self and the runner decides the kind.
	ruleAnyJob
)

// routeRule is what a session route needs before its handler runs. A repair
// rule is a break-glass repair session's route (geekdojo/geekdojo-brain#321):
// gate wraps it in RequireRepair instead of RequireSession, and authorize
// reads the repair session's capabilities (Repair only).
type routeRule struct {
	kind   ruleKind
	need   authz.Requirement
	kinds  []string
	repair bool
	// marker is how the audit record records the route besides its class
	// (audit_gate.go, geekdojo/geekdojo-brain#322).
	marker routeMarker
}

// needs is a view, control or self route.
func needs(r authz.Requirement) routeRule { return routeRule{kind: ruleNeed, need: r} }

// job is a route that submits jobs of kinds. Its floor is each kind's
// (authz.Set.PermitsKindRoute); the runner still decides each job.
func job(kinds ...string) routeRule { return routeRule{kind: ruleJob, kinds: kinds} }

// anyJob is POST /api/jobs, whose kind is the request's own: its floor is
// Self, and the runner decides the kind.
func anyJob() routeRule { return routeRule{kind: ruleAnyJob} }

// repairNeeds is a repair session's route: control under Repair.
func repairNeeds() routeRule {
	return routeRule{kind: ruleNeed, need: authz.NeedControl(authz.Repair), repair: true}
}

// repairJob is a repair session's route that submits jobs of kinds. Its
// floor is each kind's, decided on the repair session's capabilities; the
// runner still decides each job.
func repairJob(kinds ...string) routeRule {
	return routeRule{kind: ruleJob, kinds: kinds, repair: true}
}

// label is the rule as text, for the refusal record's need field and the
// route table test: view, control:<capability>, self, job:<k1>,<k2>, anyjob,
// or none, and repair: before it for a repair rule.
func (r routeRule) label() string {
	if r.repair {
		return "repair:" + routeRule{kind: r.kind, need: r.need, kinds: r.kinds}.label()
	}
	switch r.kind {
	case ruleNeed:
		switch r.need.Class {
		case authz.ClassView:
			return "view"
		case authz.ClassControl:
			return "control:" + string(r.need.Capability)
		case authz.ClassSelf:
			return "self"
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

// check decides caps against r: nil, a *authz.KindRefusal for a Job route
// whose floor refuses, or errRouteNotPermitted. The zero rule and a Job rule
// with no kinds are refused (ERR-CLOSED).
func (r routeRule) check(caps authz.Set) error {
	switch r.kind {
	case ruleNeed:
		if caps.Permits(r.need) {
			return nil
		}
	case ruleJob:
		if len(r.kinds) == 0 {
			return errRouteNotPermitted
		}
		for _, k := range r.kinds {
			if err := caps.PermitsKindRoute(k); err != nil {
				return err
			}
		}
		return nil
	case ruleAnyJob:
		if caps.Permits(authz.NeedSelf()) {
			return nil
		}
	}
	return errRouteNotPermitted
}

// codeRouteNotPermittedMsg is the sentence a route refusal answers with.
const codeRouteNotPermittedMsg = "You don't have permission to do this."

// codeNoRoleMsg is the sentence a route refusal answers a person who holds
// no console role yet with: every account after the first starts with none
// (geekdojo/geekdojo-brain#990).
const codeNoRoleMsg = "An administrator needs to give you access."

// roleless reports whether p holds none of the console's roles.
func roleless(p auth.Principal) bool {
	return !slices.ContainsFunc(p.Roles, func(r string) bool { return slices.Contains(authz.RoleNames(), r) })
}

// gate registers h at pattern behind the session and rule, and records rule
// on mux. It is the only way a session route is registered. A repair rule's
// session is the repair session (RequireRepair); every other route's is the
// console session, and a request carrying a live repair session is refused
// before it (refuseRepair). Every console route whose rule is not view or
// self is behind the control lock (auth.Service.ControlLock), so a rule of
// any other kind or class, known or not, locks (ERR-CLOSED;
// geekdojo/geekdojo-brain#1020, identity-authz §5.2).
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

// unlocked reports whether the control lock leaves rule's routes alone:
// view and self, and a repair session's, which has its own gate.
func (r routeRule) unlocked() bool {
	if r.repair {
		return true
	}
	return r.kind == ruleNeed && (r.need.Class == authz.ClassView || r.need.Class == authz.ClassSelf)
}

// authorize runs next only when the session's principal meets rule. A
// request with no principal holds nothing. A Job route's refusal answers as
// the runner would (refusedSubmit: 403 "job_" + code, the kind table's
// sentence); any other is 403 route_not_permitted. Either way one WARN
// refusal record is written under the correlation id, with the route pattern
// and never the path, the body or the person.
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
			if roleless(p) {
				msg = codeNoRoleMsg
			}
		}
		err := rule.check(caps)
		if err == nil {
			s.serveRecorded(w, r, rule, base, next)
			return
		}
		s.recordRefused(r, base)
		if s.refusedSubmit(w, r, strings.Join(rule.kinds, ","), err) {
			return
		}
		s.writeCodedError(w, r, http.StatusForbidden, codeRouteNotPermitted, msg,
			slog.String("need", rule.label()))
	})
}
