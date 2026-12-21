package auth

// The control lock (geekdojo/geekdojo-brain#987, Identity 4.5;
// identity-authz.md §5.1, IA-F11): while the identity service's sign-in
// rules differ from Rasputin's, every control capability is refused and
// view and self continue, until a re-read shows them restored. Which routes
// are control is the route's class, decided by the api's router, which
// wraps them in ControlLock (geekdojo/geekdojo-brain#1020).

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"sync"
)

// ControlGate answers whether control capabilities may run: nil allows
// them, an error locks them (*converge.Converger's ControlGate).
type ControlGate func(ctx context.Context) error

// controlLockedBody is the refusal's body while the sign-in rules differ:
// its code and its sentence.
const controlLockedBody = `{"code":"signin_rules_differ","error":"Administrator tools are locked because Rasputin's sign-in rules differ from its settings. They unlock when Rasputin restores them; see Alerts."}`

// controlApplyingBody is the refusal's body while Rasputin applies its
// sign-in rules, when no alert is raised (F-987-19).
const controlApplyingBody = `{"code":"signin_rules_applying","error":"Administrator tools are locked while Rasputin applies its sign-in rules. They unlock when it finishes."}`

// controlLockedLog and controlApplyingLog are the INFO auth.control_locked
// record's message in the same two states as the bodies (F-987-27).
const (
	controlLockedLog   = "A control request was refused: the sign-in rules differ from Rasputin's."
	controlApplyingLog = "A control request was refused: Rasputin is applying its sign-in rules."
)

// applyingLock is a gate error that locks control while Rasputin applies
// its own sign-in rules (converge.ErrSignInRulesApplying).
type applyingLock interface{ ControlApplying() bool }

// lockReason is a gate error that names its own cause: the 423 body's code
// and sentence, and the auth.control_locked record's message
// (geekdojo/geekdojo-brain#1195, F-1195-04). It lets a gate outside this
// package, such as the accounts' group-role integrity check, lock control
// with its real cause, and auth imports nothing of it.
type lockReason interface {
	ControlLockReason() (code, sentence, logMsg string)
}

// reasonBody is a lockReason's 423 body, code first.
type reasonBody struct {
	Code  string `json:"code"`
	Error string `json:"error"`
}

// controlGate is the installed gate and its logger.
type controlGate struct {
	mu   sync.RWMutex
	gate ControlGate
	log  *slog.Logger
}

// SetControlGate installs the control lock's gate and the logger its
// refusals are recorded on. Safe to call before or after Start. Nil
// uninstalls it.
func (s *Service) SetControlGate(g ControlGate, log *slog.Logger) {
	s.control.mu.Lock()
	defer s.control.mu.Unlock()
	s.control.gate, s.control.log = g, log
}

// HasControlGate reports whether a gate is installed.
func (s *Service) HasControlGate() bool {
	s.control.mu.RLock()
	defer s.control.mu.RUnlock()
	return s.control.gate != nil
}

// ControlLock wraps next so it answers 423 while the installed gate
// refuses control, with the lock's code and sentence, and one INFO
// auth.control_locked record naming the method and the route pattern. The
// api's router decides which routes it wraps: every route whose rule is
// not view, self or repair (geekdojo/geekdojo-brain#1020; identity-authz
// §5.2), so a route of an unknown class locks. With no gate installed, or
// a gate that allows, next runs.
func (s *Service) ControlLock(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.controlLocked(w, r) {
			return
		}
		next.ServeHTTP(w, r)
	})
}

// controlLocked writes the lock's refusal and reports true when the gate
// refuses.
func (s *Service) controlLocked(w http.ResponseWriter, r *http.Request) bool {
	s.control.mu.RLock()
	gate, log := s.control.gate, s.control.log
	s.control.mu.RUnlock()
	if gate == nil {
		return false
	}
	err := gate(r.Context())
	if err == nil {
		return false
	}
	body, msg := controlLockedBody, controlLockedLog
	var a applyingLock
	var lr lockReason
	switch {
	case errors.As(err, &lr):
		code, sentence, logMsg := lr.ControlLockReason()
		// A struct of two strings always marshals, so the error is dropped.
		b, _ := json.Marshal(reasonBody{Code: code, Error: sentence})
		body, msg = string(b), logMsg
	case errors.As(err, &a) && a.ControlApplying():
		body, msg = controlApplyingBody, controlApplyingLog
	}
	if log != nil {
		log.LogAttrs(r.Context(), slog.LevelInfo, msg,
			slog.String("event", "auth.control_locked"), slog.String("method", r.Method), slog.String("route", r.Pattern))
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusLocked)
	_, _ = w.Write([]byte(body))
	return true
}
