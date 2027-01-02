package runnerpools

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerstart"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// The start phases of a reservation: reserved → starting (BeginStart, with
// the start job's ID) → started or start_refused (FinishStart, or
// FinishStartByJob for a job that ended without finishing its row).

// BeginStart moves a reserved row to starting with jobID, in one IMMEDIATE
// transaction that reads the holds: a reserved row on a held board is
// deleted instead and answers ErrNoReservation, so no start is made on a
// board a running job holds.
func (l *SQLLedger) BeginStart(ctx context.Context, poolID, attemptID, jobID string) (uint64, error) {
	return l.write(ctx, "runner start begun", func(tx *sql.Tx) ([]change, error) {
		r, ok, err := rowByID(ctx, tx, attemptID)
		switch {
		case err != nil:
			return nil, fmt.Errorf("runnerpools: begin start: %w", err)
		case !ok || r.PoolID != poolID:
			return nil, ErrNoReservation
		}
		switch r.Phase {
		case proto.RunnerPoolPhaseReserved:
		case proto.RunnerPoolPhaseStarting:
			return nil, ErrAlreadyStarting
		default:
			return nil, ErrPastStarting
		}
		if reason := l.d.Held.Held()[r.NodeID]; reason != "" {
			if _, err := tx.ExecContext(ctx, `DELETE FROM runner_pool_reservations WHERE attempt_id = ?`, attemptID); err != nil {
				return nil, fmt.Errorf("runnerpools: begin start: %w", err)
			}
			return []change{{event: "runnerpools.reservation_dropped_held", row: r}}, ErrNoReservation
		}
		if _, err := tx.ExecContext(ctx, `UPDATE runner_pool_reservations SET phase = 'starting', job_id = ?, updated_at = ?
            WHERE attempt_id = ?`, jobID, l.d.Now().UnixMilli(), attemptID); err != nil {
			return nil, fmt.Errorf("runnerpools: begin start: %w", err)
		}
		r.Phase, r.JobID = proto.RunnerPoolPhaseStarting, jobID
		return []change{{event: "runnerpools.starting", row: r}}, nil
	})
}

// FinishStart moves a starting row to started, with res's runner and scale
// set, or to start_refused with refusal's code.
func (l *SQLLedger) FinishStart(ctx context.Context, attemptID string, res *runnerstart.Result, refusal *runnerstart.Refusal) error {
	_, err := l.write(ctx, "runner start finished", func(tx *sql.Tx) ([]change, error) {
		r, ok, err := rowByID(ctx, tx, attemptID)
		switch {
		case err != nil:
			return nil, fmt.Errorf("runnerpools: finish start: %w", err)
		case !ok:
			return nil, ErrNoReservation
		case r.Phase != proto.RunnerPoolPhaseStarting:
			return nil, ErrPastStarting
		}
		return l.finish(ctx, tx, r, res, refusal)
	})
	return err
}

// FinishStartByJob moves jobID's starting row to start_refused with code. A
// job with no starting row changes nothing.
func (l *SQLLedger) FinishStartByJob(ctx context.Context, jobID, code string) error {
	_, err := l.write(ctx, "runner start finished", func(tx *sql.Tx) ([]change, error) {
		rows, err := queryRows(ctx, tx, rowStartByJob, jobID)
		if err != nil {
			return nil, fmt.Errorf("runnerpools: finish start: %w", err)
		}
		var out []change
		for _, r := range rows {
			c, err := l.finish(ctx, tx, r, nil, &runnerstart.Refusal{Code: runnerstart.Code(code), Message: "The start job ended without finishing the start."})
			if err != nil {
				return nil, err
			}
			out = append(out, c...)
		}
		return out, nil
	})
	return err
}

func (l *SQLLedger) finish(ctx context.Context, tx *sql.Tx, r resRow, res *runnerstart.Result, ref *runnerstart.Refusal) ([]change, error) {
	now := l.d.Now().UnixMilli()
	if ref != nil || res == nil {
		code, reason := "", ""
		if ref != nil {
			code, reason = string(ref.Code), ref.Message
		}
		if _, err := tx.ExecContext(ctx, `UPDATE runner_pool_reservations SET phase = 'start_refused', refusal_code = ?, refusal_reason = ?,
            updated_at = ? WHERE attempt_id = ?`, code, reason, now, r.AttemptID); err != nil {
			return nil, fmt.Errorf("runnerpools: finish start: %w", err)
		}
		r.Phase, r.RefusalCode = proto.RunnerPoolPhaseStartRefused, code
		return []change{{event: "runnerpools.start_refused", row: r}}, nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE runner_pool_reservations SET phase = 'started', runner_id = ?, scale_set_id = ?,
        updated_at = ? WHERE attempt_id = ?`, res.RunnerID, res.ScaleSetID, now, r.AttemptID); err != nil {
		return nil, fmt.Errorf("runnerpools: finish start: %w", err)
	}
	r.Phase, r.RunnerID, r.ScaleSetID = proto.RunnerPoolPhaseStarted, res.RunnerID, res.ScaleSetID
	return []change{{event: "runnerpools.started", row: r}}, nil
}

// Starting is every row left starting, each with its start job's ID.
func (l *SQLLedger) Starting(ctx context.Context) ([]StartRecord, error) {
	rows, err := queryRows(ctx, l.d.Store.db, rowsStarting)
	if err != nil {
		return nil, fmt.Errorf("runnerpools: starting rows: %w", err)
	}
	out := make([]StartRecord, 0, len(rows))
	for _, r := range rows {
		rec, err := r.startRecord()
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, nil
}
