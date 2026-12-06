package updater

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identitystate"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/sysunit"
)

// identityStuckStartNet bounds the identity part of the commit gate from the
// moment it starts (D22, accounts-and-sign-in.md's clock table). It is the
// identity service's lock wait of 30 min plus its migration bound of 30 min
// (both Keycloak 26.8.2's MIGRATION_TRANSACTION_TIMEOUT default, which
// keycloak.conf leaves alone), plus 5 min for the first start, at least three
// times the slowest first start measured (80.1 s). It is longer than the
// unit's TimeoutStartSec=1h, so systemd's own failure ends a stuck start
// first. When it runs out the update is marked bad; it never commits.
const identityStuckStartNet = 65 * time.Minute

// identityCommitRecheck is how often the identity check reads its facts
// again while it waits (timer-audit row K27). It decides nothing: the
// verdict is the facts', or the net's.
const identityCommitRecheck = 5 * time.Second

// IdentityState is the identity state monitor's reading (ARCH-ISP):
// *identitystate.Monitor.
type IdentityState interface {
	State(ctx context.Context) (identitystate.State, error)
}

// IdentityLedger is the job ledger as the identity check reads it
// (ARCH-ISP): *jobs.Store.
type IdentityLedger interface {
	ListJobsByKind(ctx context.Context, kind string, limit int) ([]*jobs.Job, error)
}

// IdentityCheckDeps are the identity check's collaborators.
// NewSelfIdentityCheck refuses a nil one, an empty kind and a zero ApiStart.
type IdentityCheckDeps struct {
	State IdentityState
	// Exits reads both units' exit records, the database's first and the
	// identity service's second (sysunit.ShowExits).
	Exits func(ctx context.Context) ([]sysunit.Exit, error)
	// Ledger holds the converge, move and exit jobs.
	Ledger IdentityLedger
	// ConvergeKind and MoveKind are identity.converge and identity.move.
	ConvergeKind, MoveKind string
	// MovePending reports whether old operators still wait to be moved.
	MovePending func(ctx context.Context) (bool, error)
	// Retirer retires the identity data's pre-update copy at the commit.
	Retirer CopyRetirer
	// ApiStart is when this api started: only jobs created since it count.
	ApiStart time.Time
	// Now is the clock the wait is measured on.
	Now func() time.Time
	Log *slog.Logger
}

// SelfIdentityCheck is the identity service's gate on a control plane's
// commit of its own update (geekdojo/geekdojo-brain#1008), and the identity
// copy's retirement after it. It commits on facts only: the service reads a
// state that serves, the newest identity.converge created since this api
// started has succeeded, and the operators' move is not pending. It marks
// the update bad on a fact that says the new slot cannot serve sign-in. It
// waits on everything else, with no window deciding, until the D22 net.
type SelfIdentityCheck struct {
	d IdentityCheckDeps
	// net and recheck are identityStuckStartNet and identityCommitRecheck;
	// fields only so a test need not wait an hour.
	net, recheck time.Duration
}

// NewSelfIdentityCheck checks d and returns the check. It does no I/O.
func NewSelfIdentityCheck(d IdentityCheckDeps) (*SelfIdentityCheck, error) {
	missing := ""
	switch {
	case d.State == nil:
		missing = "State is nil"
	case d.Exits == nil:
		missing = "Exits is nil"
	case d.Ledger == nil:
		missing = "Ledger is nil"
	case d.ConvergeKind == "" || d.MoveKind == "":
		missing = "a job kind is empty"
	case d.MovePending == nil:
		missing = "MovePending is nil"
	case d.Retirer == nil:
		missing = "Retirer is nil"
	case d.ApiStart.IsZero():
		missing = "ApiStart is zero"
	case d.Now == nil:
		missing = "Now is nil"
	case d.Log == nil:
		missing = "Log is nil"
	}
	if missing != "" {
		return nil, errors.New("updater: self-update identity check: " + missing)
	}
	return &SelfIdentityCheck{d: d, net: identityStuckStartNet, recheck: identityCommitRecheck}, nil
}

// The identity check's sentences. None names a vendor, a unit or a path.
const (
	identityConvergeRunning = "Sign-in's configuration is being applied after the update."
	identityConvergeFailed  = "Sign-in's configuration could not be applied."
	identityMoveWaiting     = "Existing operators are being moved to sign-in."
	identityMoveFailed      = "Existing operators could not be moved to sign-in after the update."
	identityUnreadable      = "Whether sign-in is ready could not be read."
)

// identityVerdict is one reading's outcome: commit, bad with its sentence,
// or wait with its reason.
type identityVerdict struct {
	commit bool
	bad    string
	reason string
	state  identitystate.State
}

// identityOutages are the once-per-outage WARN flags of one Pass.
type identityOutages struct{ exits, ledger, move bool }

// Pass reads the facts now and every recheck until they give a verdict or
// the net runs out. window is not read: no window decides this gate.
func (c *SelfIdentityCheck) Pass(ctx, _ context.Context, nodeID, jobID string, note func(string)) (bool, string, error) {
	start := c.d.Now()
	var out identityOutages
	lastReason, lastMin := "", -1
	t := time.NewTicker(c.recheck)
	defer t.Stop()
	for {
		v, err := c.read(ctx, nodeID, jobID, &out)
		if err != nil {
			return false, "", err
		}
		waited := c.d.Now().Sub(start)
		switch {
		case v.bad != "":
			return false, c.bad(ctx, nodeID, jobID, v.bad), nil
		case v.commit:
			c.d.Log.InfoContext(ctx, "identity service ready for the self-update commit",
				"component", "updater", "event", "updater.self_update_identity_ready",
				"node_id", nodeID, "job_id", jobID, "waited", waited.Round(time.Second).String())
			return true, "", nil
		case waited >= c.net:
			return false, c.bad(ctx, nodeID, jobID, fmt.Sprintf(
				"Sign-in did not become ready within %d minutes of the update. The last thing it reported: %s",
				int(c.net/time.Minute), v.reason)), nil
		}
		minutes := int(waited / time.Minute)
		if v.reason != lastReason {
			c.d.Log.InfoContext(ctx, "self-update commit waiting for the identity service",
				"component", "updater", "event", "updater.self_update_identity_waiting",
				"node_id", nodeID, "job_id", jobID, "state", string(v.state), "reason", v.reason,
				"waited", waited.Round(time.Second).String())
		}
		if v.reason != lastReason || minutes != lastMin {
			note(fmt.Sprintf("%s The update has waited %d min so far, and commits once sign-in is ready.", v.reason, minutes))
		}
		lastReason, lastMin = v.reason, minutes
		select {
		case <-ctx.Done():
			return false, "", ctx.Err()
		case <-t.C:
		}
	}
}

// bad logs the verdict at WARN and returns its sentence.
func (c *SelfIdentityCheck) bad(ctx context.Context, nodeID, jobID, sentence string) string {
	c.d.Log.WarnContext(ctx, "identity service not ready; marking the self-update bad",
		"component", "updater", "event", "updater.self_update_identity_bad",
		"node_id", nodeID, "job_id", jobID, "reason", sentence)
	return sentence
}

// read takes one reading of every fact. Its error is ctx's: a reading that
// cannot finish for any other reason waits (ERR-CLOSED: never a commit).
func (c *SelfIdentityCheck) read(ctx context.Context, nodeID, jobID string, out *identityOutages) (identityVerdict, error) {
	st, err := c.d.State.State(ctx)
	if cerr := ctx.Err(); cerr != nil {
		return identityVerdict{}, cerr
	}
	if err != nil {
		return identityVerdict{reason: identityUnreadable, state: "unreadable"}, nil
	}
	v := identityVerdict{state: st}
	switch st {
	case identitystate.Failed, identitystate.OutOfMemory, identitystate.Held:
		v.bad = "Sign-in could not start after the update: " + st.Sentence()
		return v, nil
	}

	exits, err := c.d.Exits(ctx)
	c.outage(ctx, &out.exits, err, nodeID, jobID, "the identity units' exit records could not be read; the commit waits")
	if err == nil {
		if s := c.exitSentence(ctx, exits); s != "" {
			v.bad = s
			return v, nil
		}
	}

	pending, perr := c.d.MovePending(ctx)
	c.outage(ctx, &out.move, perr, nodeID, jobID, "whether the operators' move is pending could not be read; the commit waits")
	move, merr := c.newest(ctx, c.d.MoveKind)
	conv, cerr := c.newest(ctx, c.d.ConvergeKind)
	c.outage(ctx, &out.ledger, errors.Join(merr, cerr), nodeID, jobID, "the identity jobs could not be read; the commit waits")
	if ctx.Err() != nil {
		return identityVerdict{}, ctx.Err()
	}
	if perr == nil && pending && merr == nil && move != nil && move.Status == jobs.StatusFailed {
		v.bad = identityMoveFailed
		return v, nil
	}

	switch {
	case st.Blocks():
		v.reason = st.Sentence()
	case err != nil || perr != nil || merr != nil || cerr != nil:
		v.reason = identityUnreadable
	case conv == nil || conv.Status == jobs.StatusQueued || conv.Status == jobs.StatusRunning:
		v.reason = identityConvergeRunning
	case conv.Status != jobs.StatusSucceeded:
		v.reason = identityConvergeFailed
	case pending:
		v.reason = identityMoveWaiting
	default:
		v.commit = true
	}
	return v, nil
}

// exitSentence is "" when neither unit has exited this boot, else the
// sentence naming what happened. Out of memory is said only on a fact that
// says it (F-1008-10). For the identity service that fact is an
// identity.service_exit job recorded since this api started, which the
// monitor records from the unit's own exit record and which survives the
// automatic restart. The database has no such record: its Result of oom-kill
// is a best-effort clue only, because systemd sets Result back to success
// when it restarts the unit 100 ms later, so a reading taken after the
// restart sees NRestarts alone and says the database stopped unexpectedly.
// The verdict is bad either way; only the sentence differs.
func (c *SelfIdentityCheck) exitSentence(ctx context.Context, exits []sysunit.Exit) string {
	if len(exits) != 2 {
		return ""
	}
	names := [2]string{"sign-in database", "sign-in service"}
	for i, e := range exits {
		if e.NRestarts == 0 && e.Result == "success" {
			continue
		}
		oom := e.Result == "oom-kill"
		if !oom && i == 1 {
			if j, err := c.newest(ctx, identitystate.ExitKind); err == nil && j != nil {
				oom = true
			}
		}
		switch {
		case oom:
			return fmt.Sprintf("The %s ran out of memory after the update and was restarted.", names[i])
		case e.NRestarts == 0:
			return fmt.Sprintf("The %s stopped unexpectedly after the update.", names[i])
		case e.NRestarts == 1:
			return fmt.Sprintf("The %s stopped unexpectedly after the update and was restarted 1 time.", names[i])
		default:
			return fmt.Sprintf("The %s stopped unexpectedly after the update and was restarted %d times.", names[i], e.NRestarts)
		}
	}
	return ""
}

// newest is the newest job of kind created since this api started, or nil.
func (c *SelfIdentityCheck) newest(ctx context.Context, kind string) (*jobs.Job, error) {
	js, err := c.d.Ledger.ListJobsByKind(ctx, kind, 1)
	if err != nil || len(js) == 0 || js[0].CreatedAt.Before(c.d.ApiStart) {
		return nil, err
	}
	return js[0], nil
}

// outage logs msg at WARN once per run of errors on flag, and clears flag
// on a nil err.
func (c *SelfIdentityCheck) outage(ctx context.Context, flag *bool, err error, nodeID, jobID, msg string) {
	if err != nil && !*flag && ctx.Err() == nil {
		c.d.Log.WarnContext(ctx, msg, "component", "updater", "event", "updater.self_update_identity_unreadable",
			"node_id", nodeID, "job_id", jobID, "err", err.Error())
	}
	*flag = err != nil
}

// Committed retires the identity data's pre-update copy once the agent has
// accepted mark-good. A failed retirement does not undo the commit: the
// retirer has logged it at ERROR, and the next update replaces the copy.
func (c *SelfIdentityCheck) Committed(ctx context.Context, jobID string) {
	_ = c.d.Retirer.RetireCopy(ctx, jobID)
}
