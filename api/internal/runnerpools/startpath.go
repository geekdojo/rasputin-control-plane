package runnerpools

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerstart"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// The start phases of a reservation: reserved → starting (BeginStart, with
// the start job's ID) → admitted (Admitted, once the node holds a created
// worker) → started or start_refused (FinishStart, or FinishStartByJob for a
// job that ended without finishing its row).

// startJobOwns is whether a row in phase belongs to its start job: starting,
// or admitted (the node holds a created worker and the job is still at it).
// Every place that leaves a start job's row to that job asks it.
func startJobOwns(phase string) bool {
	return phase == proto.RunnerPoolPhaseStarting || phase == proto.RunnerPoolPhaseAdmitted
}

// msgHeld is the start_refused sentence for a board held after the
// reservation was made.
const msgHeld = "The board was held for maintenance after the reservation was made, so the runner was not started."

// msgStartStale is the start_refused sentence for a pool whose settings
// changed after the reservation was made.
const msgStartStale = "The pool's settings changed after the reservation was made, so the runner was not started."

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
		switch {
		case r.Phase == proto.RunnerPoolPhaseReserved:
		case startJobOwns(r.Phase):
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

// Admitted moves jobID's starting row to admitted, in one IMMEDIATE
// transaction: the check of the slot right before the registration is
// minted. A board held since the reservation finishes the row start_refused
// with RefusalHeld, and a pool whose generation moved with
// RefusalStaleGeneration; either answers the *runnerstart.Refusal it
// recorded. A row that is not starting under jobID answers ErrNoReservation
// or ErrPastStarting and changes nothing.
func (l *SQLLedger) Admitted(ctx context.Context, poolID, attemptID, jobID string) error {
	_, err := l.write(ctx, "runner worker admitted", func(tx *sql.Tx) ([]change, error) {
		r, ok, err := rowByID(ctx, tx, attemptID)
		switch {
		case err != nil:
			return nil, fmt.Errorf("runnerpools: admitted: %w", err)
		case !ok || r.PoolID != poolID:
			return nil, ErrNoReservation
		case r.Phase != proto.RunnerPoolPhaseStarting || r.JobID != jobID:
			return nil, ErrPastStarting
		}
		p, ok, err := readPool(ctx, tx, poolByPoolID, poolID)
		if err != nil {
			return nil, fmt.Errorf("runnerpools: admitted: %w", err)
		}
		var ref *runnerstart.Refusal
		switch {
		case !ok || p.Generation != r.Generation:
			ref = &runnerstart.Refusal{Code: RefusalStaleGeneration, Message: msgStartStale}
		case l.d.Held.Held()[r.NodeID] != "":
			ref = &runnerstart.Refusal{Code: RefusalHeld, Message: msgHeld}
		}
		if ref != nil {
			c, err := l.finish(ctx, tx, r, nil, ref)
			if err != nil {
				return nil, err
			}
			return c, ref
		}
		if _, err := tx.ExecContext(ctx, `UPDATE runner_pool_reservations SET phase = 'admitted', updated_at = ?
            WHERE attempt_id = ?`, l.d.Now().UnixMilli(), attemptID); err != nil {
			return nil, fmt.Errorf("runnerpools: admitted: %w", err)
		}
		r.Phase = proto.RunnerPoolPhaseAdmitted
		return []change{{event: "runnerpools.admitted", row: r}}, nil
	})
	return err
}

// FinishStart moves a starting or admitted row to started, with res's runner
// and scale set, or to start_refused with refusal's code.
func (l *SQLLedger) FinishStart(ctx context.Context, attemptID string, res *runnerstart.Result, refusal *runnerstart.Refusal) error {
	_, err := l.write(ctx, "runner start finished", func(tx *sql.Tx) ([]change, error) {
		r, ok, err := rowByID(ctx, tx, attemptID)
		switch {
		case err != nil:
			return nil, fmt.Errorf("runnerpools: finish start: %w", err)
		case !ok:
			return nil, ErrNoReservation
		case !startJobOwns(r.Phase):
			return nil, ErrPastStarting
		}
		return l.finish(ctx, tx, r, res, refusal)
	})
	return err
}

// FinishStartByJob moves jobID's starting or admitted row to start_refused
// with code. A job with no such row changes nothing.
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

// Starting is every row left starting or admitted, each with its start
// job's ID.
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
