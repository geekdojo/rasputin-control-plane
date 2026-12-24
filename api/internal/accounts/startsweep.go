package accounts

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
)

// The start sweep (geekdojo/geekdojo-brain#1287, capabilities.md §7.3): once
// per api start, after identity is ready, the accounts are brought to what
// this release reads, under the one accounts lock, in order: the console
// client's roles made the role table's (ConsoleRoleIntegrity), each group's
// roles put back to the record and the record rows of groups gone pruned
// (GroupRoleIntegrity), each designation's roles column written back as
// mergeRoles reads it and the retired authz.RetiredNetworkGrant cleared
// from its network column (Designations.Normalize), and that grant removed
// from every account's network grants (Users.ClearNetworkGrant,
// geekdojo/geekdojo-brain#1292). Every step is safe to repeat. It runs at a drain pass's end, the readiness fact read first; no
// timer decides anything (ARCH-FACTS). Until it is done, account Jobs are
// held at the door (GatedRequests) and an update's commit waits on it
// (SweepCheck). A password reset and a break-glass repair don't wait on it:
// they change credentials only.

// The sweep's steps, as its failure names them.
const (
	sweepStepConsoleRoles = "console_roles"
	sweepStepGroupRoles   = "group_roles"
	sweepStepDesignations = "designations"
	sweepStepNetwork      = "network_grants"
)

// ErrAccountsUpdating is an account request while the sweep is running
// with identity ready: answered 503 accounts_updating.
var ErrAccountsUpdating = errors.New("accounts: Rasputin is updating accounts")

// ErrAccountsUpdateFailed is an account request after the sweep failed with
// identity ready (F-1287-09): its own answer, 503 accounts_update_failed.
var ErrAccountsUpdateFailed = errors.New("accounts: Rasputin couldn't finish updating accounts")

// ErrIdentityNotReady is an account request before the sweep is done while
// identity isn't ready (F-1287-03). It wraps ErrIdentityUnavailable, so the
// api answers it as it answers every identity outage, 503
// identity_not_ready.
var ErrIdentityNotReady = fmt.Errorf("accounts: the identity service isn't ready: %w", ErrIdentityUnavailable)

// errSweepCheck is a check step that reported a difference it couldn't
// repair; its own record says which.
var errSweepCheck = errors.New("accounts: the check couldn't repair what it found")

// SweepReadiness is identity's readiness fact (*identitystate.Monitor).
type SweepReadiness interface {
	Ready(ctx context.Context) error
}

// LockedCheck is an integrity check run by a caller holding the accounts
// lock (*ConsoleRoleIntegrity, *GroupRoleIntegrity).
type LockedCheck interface {
	CheckLocked(ctx context.Context) bool
}

// SweepUsers is the accounts the sweep reads and writes (*Users): the
// realm's groups, and the clearing of a retired network grant.
type SweepUsers interface {
	Groups(ctx context.Context) ([]Group, error)
	ClearNetworkGrant(ctx context.Context, grant string) (int, error)
}

// SweepDesignations normalises the designations (*Designations).
type SweepDesignations interface {
	Normalize(ctx context.Context) (int, error)
}

// StartSweepDeps are a StartSweep's collaborators.
type StartSweepDeps struct {
	// Lock is the one accounts lock, held through a run.
	Lock         sync.Locker
	ConsoleRoles LockedCheck
	Groups       LockedCheck
	// Record is the group roles' record, whose rows of groups Users no
	// longer lists are pruned.
	Record       GroupRoleRecord
	Users        SweepUsers
	Designations SweepDesignations
	Ready        SweepReadiness
	Now          func() time.Time
	Log          *slog.Logger
}

// StartSweep is the start sweep: an events.PassSink, and the state the gate
// and the commit check read.
type StartSweep struct {
	d   StartSweepDeps
	log *slog.Logger

	mu sync.Mutex
	// done says a run succeeded; failed names the step the last run stopped
	// at, "" for none; warned that the run of failures has its one WARN.
	done    bool
	failed  string
	warned  bool
	changed chan struct{}
}

var _ events.PassSink = (*StartSweep)(nil)

// NewStartSweep checks d and returns the sweep, not done. It does no I/O.
func NewStartSweep(d StartSweepDeps) (*StartSweep, error) {
	if d.Lock == nil || d.ConsoleRoles == nil || d.Groups == nil || d.Record == nil || d.Users == nil || d.Designations == nil ||
		d.Ready == nil || d.Now == nil || d.Log == nil {
		return nil, errors.New("accounts: NewStartSweep: a collaborator is nil")
	}
	return &StartSweep{d: d, log: d.Log.With("component", "accounts"), changed: make(chan struct{})}, nil
}

// PassStarted does nothing.
func (s *StartSweep) PassStarted(context.Context, uint64) {}

// PassEnded runs the sweep while it isn't done. Before identity is ready it
// does nothing: no lock is taken, and it is neither done nor failed.
func (s *StartSweep) PassEnded(ctx context.Context, _ uint64) {
	if done, _, _ := s.state(); done {
		return
	}
	if s.d.Ready.Ready(ctx) != nil {
		return
	}
	s.run(ctx)
}

// run is one sweep, its steps in order under one hold of the accounts lock.
// A step that fails ends the run with failed naming it; the first failure of
// a run of failures is one WARN. Success is one INFO with the rows written
// and the run's duration, and no name.
func (s *StartSweep) run(ctx context.Context) {
	start := s.d.Now()
	s.d.Lock.Lock()
	defer s.d.Lock.Unlock()
	n, step, err := s.steps(ctx)
	if err != nil {
		s.mu.Lock()
		first := !s.warned
		s.warned = true
		s.mu.Unlock()
		s.set(false, step)
		if first {
			s.log.LogAttrs(ctx, slog.LevelWarn, "Rasputin couldn't finish updating accounts after it started; it tries again on the next pass, and account changes wait until it does.",
				slog.String("event", "accounts.sweep.failed"), slog.String("step", step), slog.String("err_kind", sweepErrKind(err)))
		}
		return
	}
	s.mu.Lock()
	s.warned = false
	s.mu.Unlock()
	s.set(true, "")
	s.log.LogAttrs(ctx, slog.LevelInfo, "Rasputin updated the accounts after it started.",
		slog.String("event", "accounts.sweep.done"), slog.Int("designations_normalized", n.normalized),
		slog.Int("group_rows_pruned", n.pruned), slog.Int("network_grants_cleared", n.cleared), slog.Int64("duration_ms", s.d.Now().Sub(start).Milliseconds()))
}

// sweepCounts are what a run wrote: the group rows pruned, the designations
// written and the accounts whose network grants were cleared.
type sweepCounts struct{ pruned, normalized, cleared int }

// steps runs the four steps and returns what they wrote, and on a failure
// the step and its error.
func (s *StartSweep) steps(ctx context.Context) (sweepCounts, string, error) {
	var n sweepCounts
	if !s.d.ConsoleRoles.CheckLocked(ctx) {
		return n, sweepStepConsoleRoles, errSweepCheck
	}
	if !s.d.Groups.CheckLocked(ctx) {
		return n, sweepStepGroupRoles, errSweepCheck
	}
	var err error
	if n.pruned, err = s.prune(ctx); err != nil {
		return n, sweepStepGroupRoles, err
	}
	if n.normalized, err = s.d.Designations.Normalize(ctx); err != nil {
		return n, sweepStepDesignations, err
	}
	if n.cleared, err = s.d.Users.ClearNetworkGrant(ctx, authz.RetiredNetworkGrant); err != nil {
		return n, sweepStepNetwork, err
	}
	return n, "", nil
}

// prune deletes the record rows of every group the realm no longer lists,
// and returns how many rows it deleted. A failed list deletes nothing.
func (s *StartSweep) prune(ctx context.Context) (int, error) {
	groups, err := s.d.Users.Groups(ctx)
	if err != nil {
		return 0, err
	}
	rec, err := s.d.Record.All(ctx)
	if err != nil {
		return 0, err
	}
	live := make(map[string]bool, len(groups))
	for _, g := range groups {
		live[g.ID] = true
	}
	n := 0
	for id, roles := range rec {
		if live[id] {
			continue
		}
		if err := s.d.Record.Delete(ctx, id); err != nil {
			return n, err
		}
		n += len(roles)
	}
	return n, nil
}

// sweepErrKind is a failure's class for the record: a check that couldn't
// repair, or the Admin API's kind.
func sweepErrKind(err error) string {
	if errors.Is(err, errSweepCheck) {
		return "check"
	}
	return ErrKind(err)
}

// set records a run's outcome and wakes every waiter on changed.
func (s *StartSweep) set(done bool, failed string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.done, s.failed = done, failed
	close(s.changed)
	s.changed = make(chan struct{})
}

// state is whether the sweep is done, the step its last run failed at, and
// a channel closed at its next outcome.
func (s *StartSweep) state() (bool, string, <-chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.done, s.failed, s.changed
}

// Gate is the sweep's answer to an account request: nil once done; until
// then ErrIdentityNotReady while identity isn't ready, ErrAccountsUpdateFailed
// after a run failed, and ErrAccountsUpdating while it hasn't finished.
func (s *StartSweep) Gate(ctx context.Context) error {
	done, failed, _ := s.state()
	switch {
	case done:
		return nil
	case s.d.Ready.Ready(ctx) != nil:
		return ErrIdentityNotReady
	case failed != "":
		return ErrAccountsUpdateFailed
	}
	return ErrAccountsUpdating
}

// AccountRequests decides account change requests (*Requests).
type AccountRequests interface {
	Request(ctx context.Context, by authz.Submitter, sid string, in RequestInput) (Answer, error)
	RequestAll(ctx context.Context, by authz.Submitter, sid string, ins []RequestInput, token string) (Answer, error)
}

// SweepGate answers whether account requests may go ahead (*StartSweep).
type SweepGate interface {
	Gate(ctx context.Context) error
}

// GatedRequests is POST /api/accounts/jobs' requests behind the start
// sweep: Next decides a request once Sweep's gate is open, and each one
// before is refused with the gate's error, its value destroyed, nothing
// decided or submitted.
type GatedRequests struct {
	Next  AccountRequests
	Sweep SweepGate
}

// Request is Next.Request once the gate is open.
func (g GatedRequests) Request(ctx context.Context, by authz.Submitter, sid string, in RequestInput) (Answer, error) {
	if err := g.Sweep.Gate(ctx); err != nil {
		in.Value.Destroy()
		return Answer{}, err
	}
	return g.Next.Request(ctx, by, sid, in)
}

// RequestAll is Next.RequestAll once the gate is open.
func (g GatedRequests) RequestAll(ctx context.Context, by authz.Submitter, sid string, ins []RequestInput, token string) (Answer, error) {
	if err := g.Sweep.Gate(ctx); err != nil {
		for _, in := range ins {
			in.Value.Destroy()
		}
		return Answer{}, err
	}
	return g.Next.RequestAll(ctx, by, sid, ins, token)
}

// sentenceSweepBad is the mark-bad sentence of an update whose sweep failed.
const sentenceSweepBad = "Rasputin couldn't finish updating accounts after the update, so it was rolled back."

// SweepCheck is the start sweep's gate on a control plane's commit of its
// own update (an updater.CommitCheck): it commits once the sweep is done and
// marks the update bad once a run failed, so a release that can't read the
// accounts falls back.
type SweepCheck struct {
	sweep *StartSweep
	log   *slog.Logger
}

// NewSweepCheck returns the check over sweep. It refuses a nil argument.
func NewSweepCheck(sweep *StartSweep, log *slog.Logger) (*SweepCheck, error) {
	if sweep == nil || log == nil {
		return nil, errors.New("accounts: NewSweepCheck: a collaborator is nil")
	}
	return &SweepCheck{sweep: sweep, log: log}, nil
}

// Pass answers at once when the sweep is done (true) or failed (false and
// sentenceSweepBad); otherwise it waits on the sweep's next outcome or ctx,
// with no timer of its own: the window is not read. A ctx that ends first is
// its error and no verdict, so the next api start resumes the job.
func (c *SweepCheck) Pass(ctx, _ context.Context, nodeID, jobID string, _ func(string)) (bool, string, error) {
	for {
		done, failed, changed := c.sweep.state()
		switch {
		case done:
			c.log.LogAttrs(ctx, slog.LevelInfo, "the accounts were updated for the self-update commit",
				slog.String("component", "updater"), slog.String("event", "updater.self_update_accounts_swept"),
				slog.String("node_id", nodeID), slog.String("job_id", jobID))
			return true, "", nil
		case failed != "":
			c.log.LogAttrs(ctx, slog.LevelWarn, "the accounts couldn't be updated after the self-update; marking it bad",
				slog.String("component", "updater"), slog.String("event", "updater.self_update_accounts_bad"),
				slog.String("step", failed), slog.String("node_id", nodeID), slog.String("job_id", jobID))
			return false, sentenceSweepBad, nil
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return false, "", ctx.Err()
		}
	}
}

// Committed does nothing: the sweep keeps no copy to retire.
func (*SweepCheck) Committed(context.Context, string) {}
