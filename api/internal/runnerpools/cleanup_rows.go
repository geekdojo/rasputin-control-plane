package runnerpools

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"

	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerstart"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// The ledger rows' cleanup phases (geekdojo/geekdojo-brain#1229, Part B):
// a started, exited or start_refused row is released, and a started row
// retired, by a cleanup job bound in cleanup_job_id; the job settles the
// row from the teardown's facts. Each change is one IMMEDIATE transaction
// through writeRows, except binding a job, which changes cleanup_job_id
// alone: no seq, no updated_at, no signal.

// The refusal codes a settled row keeps after NodeClean, while GitHub still
// counts its runner (hand-off item 3 of geekdojo/geekdojo-brain#1220).
const (
	CodeRegistrationBusy  = "registration_busy"
	CodeGitHubUnavailable = string(runnerstart.CodeGitHubUnavailable)
	CodeConflict          = string(runnerstart.CodeConflict)
)

// More of the ledger's row reads, each a complete literal statement.
const (
	rowsByNode = `SELECT ` + resCols + ` FROM runner_pool_reservations WHERE node_id = ? ORDER BY created_at, attempt_id`
	rowsKept   = `SELECT ` + resCols + ` FROM runner_pool_reservations WHERE pool_id = ? AND phase = 'releasing'
        AND node_clean = 1 AND refusal_code IN ('registration_busy', 'github_unavailable') ORDER BY created_at, attempt_id`
	nodesWithRows = `SELECT DISTINCT node_id FROM runner_pool_reservations ORDER BY node_id`
)

// errNoJob is a cleanup transition that needs no job: the prepare's answer
// that keeps SubmitPrepared from creating one.
var errNoJob = errors.New("runnerpools: no cleanup job is needed")

// beginCleanup moves attemptID's row of poolID into its cleanup phase with
// jobID bound, for Release (retire false) or Retire (retire true). It
// answers errNoJob, with the seq, when the row needed no job: a reserved row
// released is deleted, and a row already on its way is left as it is.
func (s *Store) beginCleanup(ctx context.Context, log *slog.Logger, poolID, attemptID, jobID string, retire bool) (uint64, error) {
	var noJob bool
	seq, err := s.writeRows(ctx, log, "runner reservation cleanup begun", func(tx *sql.Tx) ([]change, error) {
		r, ok, err := rowByID(ctx, tx, attemptID)
		switch {
		case err != nil:
			return nil, fmt.Errorf("runnerpools: cleanup: %w", err)
		case !ok || r.PoolID != poolID:
			return nil, ErrNoReservation
		}
		to := proto.RunnerPoolPhaseReleasing
		if retire {
			switch r.Phase {
			case proto.RunnerPoolPhaseStarted:
				to = proto.RunnerPoolPhaseRetiring
			case proto.RunnerPoolPhaseRetiring:
				noJob = true
				return nil, nil
			default:
				return nil, refusal(proto.RunnerPoolConflict, msgRetireStarted, "the row is "+r.Phase)
			}
		} else {
			switch r.Phase {
			case proto.RunnerPoolPhaseReserved:
				if _, err := tx.ExecContext(ctx, `DELETE FROM runner_pool_reservations WHERE attempt_id = ?`, attemptID); err != nil {
					return nil, fmt.Errorf("runnerpools: release: %w", err)
				}
				noJob = true
				return []change{{event: "runnerpools.released", row: r}}, nil
			case proto.RunnerPoolPhaseStarting:
				return nil, ErrAlreadyStarting
			case proto.RunnerPoolPhaseStarted, proto.RunnerPoolPhaseExited, proto.RunnerPoolPhaseStartRefused, proto.RunnerPoolPhaseAdmitted:
			default: // releasing or retiring: already on its way
				noJob = true
				return nil, nil
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE runner_pool_reservations SET phase = ?, cleanup_job_id = ?, updated_at = ?
            WHERE attempt_id = ?`, to, jobID, s.now().UnixMilli(), attemptID); err != nil {
			return nil, fmt.Errorf("runnerpools: cleanup: %w", err)
		}
		r.Phase, r.CleanupJobID = to, jobID
		return []change{{event: "runnerpools." + to, row: r}}, nil
	})
	if err == nil && noJob {
		return seq, errNoJob
	}
	return seq, err
}

// bindCleanup binds newJob to attemptID's row in place of oldJob, and
// answers false when the row is gone or has another job bound by now. It
// changes cleanup_job_id alone.
func (s *Store) bindCleanup(ctx context.Context, attemptID, oldJob, newJob string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE runner_pool_reservations SET cleanup_job_id = ? WHERE attempt_id = ? AND cleanup_job_id = ?`,
		newJob, attemptID, oldJob)
	if err != nil {
		return false, fmt.Errorf("runnerpools: bind a cleanup job: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("runnerpools: bind a cleanup job: %w", err)
	}
	return n == 1, nil
}

// cleanupRow is attemptID's row, or false when it is gone.
func (s *Store) cleanupRow(ctx context.Context, attemptID string) (resRow, bool, error) {
	r, ok, err := rowByID(ctx, s.db, attemptID)
	if err != nil {
		return resRow{}, false, fmt.Errorf("runnerpools: read the reservation %s: %w", attemptID, err)
	}
	return r, ok, nil
}

// keptRows is poolID's freed rows GitHub still counts a runner for.
func (s *Store) keptRows(ctx context.Context, poolID string) ([]resRow, error) {
	rows, err := queryRows(ctx, s.db, rowsKept, poolID)
	if err != nil {
		return nil, fmt.Errorf("runnerpools: kept rows: %w", err)
	}
	return rows, nil
}

// nodeRows is every row on node.
func (s *Store) nodeRows(ctx context.Context, node string) ([]resRow, error) {
	rows, err := queryRows(ctx, s.db, rowsByNode, node)
	if err != nil {
		return nil, fmt.Errorf("runnerpools: rows of %s: %w", node, err)
	}
	return rows, nil
}

// liveNodes is every node with a row.
func (s *Store) liveNodes(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, nodesWithRows)
	if err != nil {
		return nil, fmt.Errorf("runnerpools: nodes with rows: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, fmt.Errorf("runnerpools: nodes with rows: %w", err)
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// settlement is how a cleanup job settles its row: deleted, freed and kept
// with a code, kept unfreed with a code, or back to started.
type settlement struct {
	event, msg string
	level      slog.Level
	row        resRow
	del        bool
}

// settle writes what jobID's teardown did to attemptID's row. It changes
// nothing when the row is gone or has another job bound, and nothing when a
// freed row's registration is still kept: only its removal deletes it, so a
// busy answer loops on nothing.
func (s *Store) settle(ctx context.Context, log *slog.Logger, attemptID, jobID string, res runnerstart.TeardownResult, terr error) error {
	var out *settlement
	_, err := s.writeRows(ctx, log, "runner reservation cleanup settled", func(tx *sql.Tx) ([]change, error) {
		r, ok, err := rowByID(ctx, tx, attemptID)
		if err != nil {
			return nil, fmt.Errorf("runnerpools: settle: %w", err)
		}
		if !ok || r.CleanupJobID != jobID {
			return nil, nil
		}
		st := settleRow(r, res, terr)
		if st == nil {
			return nil, nil
		}
		now := s.now().UnixMilli()
		if st.del {
			_, err = tx.ExecContext(ctx, `DELETE FROM runner_pool_reservations WHERE attempt_id = ?`, attemptID)
		} else {
			_, err = tx.ExecContext(ctx, `UPDATE runner_pool_reservations SET phase = ?, node_clean = ?, refusal_code = ?,
                correlation_id = ?, updated_at = ? WHERE attempt_id = ?`, st.row.Phase, st.row.NodeClean, st.row.RefusalCode,
				st.row.CorrelationID, now, attemptID)
		}
		if err != nil {
			return nil, fmt.Errorf("runnerpools: settle: %w", err)
		}
		out = st
		return []change{{event: st.event, row: st.row}}, nil
	})
	if err != nil {
		return err
	}
	if out != nil && out.level > slog.LevelInfo {
		log.LogAttrs(ctx, out.level, out.msg,
			slog.String("component", "runnerpools"),
			slog.String("event", out.event),
			slog.String("pool_id", out.row.PoolID),
			slog.String("attempt_id", out.row.AttemptID),
			slog.String("node_id", out.row.NodeID),
			slog.Int64("runner_id", out.row.RunnerID),
			slog.String("refusal_code", out.row.RefusalCode),
			slog.String("correlation_id", out.row.CorrelationID))
	}
	return nil
}

// settleRow is the rule for what a teardown did to r (hand-off items 3, 6
// and 8; F-1229-25), or nil for no change.
func settleRow(r resRow, res runnerstart.TeardownResult, terr error) *settlement {
	var ref *runnerstart.Refusal
	code, corr := "", ""
	if errors.As(terr, &ref) {
		code, corr = string(ref.Code), ref.CorrelationID
	} else if terr != nil {
		code = CodeGitHubUnavailable
	}
	out := r
	if r.NodeClean {
		if res.RegistrationRemoved {
			return &settlement{event: "runnerpools.cleaned", row: out, del: true}
		}
		return nil
	}
	if res.NodeClean {
		if res.RegistrationRemoved || r.RunnerID == 0 {
			return &settlement{event: "runnerpools.cleaned", row: out, del: true}
		}
		out.Phase, out.NodeClean, out.CorrelationID = proto.RunnerPoolPhaseReleasing, true, ""
		out.RefusalCode = CodeGitHubUnavailable
		if res.RegistrationBusy {
			out.RefusalCode = CodeRegistrationBusy
		}
		return &settlement{event: "runnerpools.kept", row: out, level: slog.LevelWarn,
			msg: "runner board freed; its runner registration is kept until GitHub stops counting it"}
	}
	switch {
	case code == CodeConflict && r.Phase == proto.RunnerPoolPhaseRetiring:
		out.Phase, out.RefusalCode = proto.RunnerPoolPhaseStarted, CodeConflict
		return &settlement{event: "runnerpools.retire_conflict", row: out}
	case code == CodeConflict:
		out.RefusalCode = CodeConflict
		return &settlement{event: "runnerpools.release_conflict", row: out}
	case code == CodeCleanupUnresolved:
		out.RefusalCode, out.CorrelationID = code, corr
		return &settlement{event: "runnerpools.cleanup_unresolved", row: out, level: slog.LevelError,
			msg: "runner cleanup could not be verified; the board stays out of service"}
	case code == "":
		return nil
	}
	out.RefusalCode = code
	return &settlement{event: "runnerpools.kept", row: out, level: slog.LevelWarn,
		msg: "runner cleanup did not finish; the row and its board are kept"}
}

// exitFacts is a worker's exit as the ledger records it.
type exitFacts struct {
	NodeID, PoolID, AttemptID string
	Exit                      proto.RunnerWorkerExit
}

// markExited records a worker's exit on its row: a started row becomes
// exited, a releasing or retiring row keeps its phase. It answers the row
// after the change and false for an attempt the ledger has no row of on
// that node and pool.
func (s *Store) markExited(ctx context.Context, log *slog.Logger, f exitFacts) (resRow, bool, error) {
	var out resRow
	var known bool
	_, err := s.writeRows(ctx, log, "runner worker exited", func(tx *sql.Tx) ([]change, error) {
		r, ok, err := rowByID(ctx, tx, f.AttemptID)
		if err != nil {
			return nil, fmt.Errorf("runnerpools: exit: %w", err)
		}
		if !ok || r.NodeID != f.NodeID || r.PoolID != f.PoolID {
			return nil, nil
		}
		known = true
		if r.Phase == proto.RunnerPoolPhaseStarted {
			r.Phase = proto.RunnerPoolPhaseExited
		}
		if _, err := tx.ExecContext(ctx, `UPDATE runner_pool_reservations SET phase = ?, exit_code = ?, oom_killed = ?,
            refusal_reason = ?, updated_at = ? WHERE attempt_id = ?`, r.Phase, f.Exit.ExitCode, f.Exit.OOMKilled,
			string(f.Exit.RefusalReason), s.now().UnixMilli(), f.AttemptID); err != nil {
			return nil, fmt.Errorf("runnerpools: exit: %w", err)
		}
		out = r
		return []change{{event: "runnerpools.exited", row: r}}, nil
	})
	return out, known, err
}

// StopOutcome is what StopJobs found on a board: Freed when no pool job
// holds it, Pending while a runner is still starting, and Unconfirmable,
// with the row's correlation ID (else its attempt ID), when its cleanup cannot say when it is
// free. Otherwise a stop is under way, and the board frees when its job
// settles.
type StopOutcome struct {
	Freed         bool
	Pending       bool
	Unconfirmable bool
	AttemptID     string
	CorrelationID string
	// Code is an unconfirmable row's refusal code.
	Code string
}

// requestStop is StopJobs' one transaction on node's unfreed row: a started,
// exited or start_refused row gets stop_requested and Release's own move to
// releasing, with no job bound yet; a releasing or retiring row gets
// stop_requested. It answers the outcome and the row to submit a cleanup
// job for, if any.
func (s *Store) requestStop(ctx context.Context, log *slog.Logger, node string) (StopOutcome, *resRow, error) {
	var out StopOutcome
	var submit *resRow
	_, err := s.writeRows(ctx, log, "runner stop requested", func(tx *sql.Tx) ([]change, error) {
		unfreed, err := unfreedByNode(ctx, tx)
		if err != nil {
			return nil, fmt.Errorf("runnerpools: stop: %w", err)
		}
		r, ok := unfreed[node]
		if !ok || r.Phase == proto.RunnerPoolPhaseReserved {
			out.Freed = true
			return nil, nil
		}
		out.AttemptID = r.AttemptID
		use := BoardUse{RefusalCode: r.RefusalCode}
		switch {
		case r.Phase == proto.RunnerPoolPhaseStarting:
			out.Pending = true
			return nil, nil
		case use.Unconfirmable():
			// Only cleanup_unresolved keeps the teardown's own reference;
			// the others are named by the attempt, the ID every teardown
			// request for the row carries as its correlation ID.
			out.Unconfirmable, out.CorrelationID, out.Code = true, r.CorrelationID, r.RefusalCode
			if out.CorrelationID == "" {
				out.CorrelationID = r.AttemptID
			}
			return nil, nil
		}
		switch r.Phase {
		case proto.RunnerPoolPhaseStarted, proto.RunnerPoolPhaseExited, proto.RunnerPoolPhaseStartRefused:
			r.Phase, r.CleanupJobID = proto.RunnerPoolPhaseReleasing, ""
		case proto.RunnerPoolPhaseReleasing, proto.RunnerPoolPhaseRetiring:
			if r.StopRequested {
				submit = &r
				return nil, nil
			}
		default:
			out.Unconfirmable = true
			return nil, nil
		}
		r.StopRequested = true
		if _, err := tx.ExecContext(ctx, `UPDATE runner_pool_reservations SET phase = ?, cleanup_job_id = ?, stop_requested = 1,
            updated_at = ? WHERE attempt_id = ?`, r.Phase, r.CleanupJobID, s.now().UnixMilli(), r.AttemptID); err != nil {
			return nil, fmt.Errorf("runnerpools: stop: %w", err)
		}
		submit = &r
		return []change{{event: "runnerpools.stop_requested", row: r}}, nil
	})
	if err != nil {
		return StopOutcome{}, nil, err
	}
	return out, submit, nil
}
