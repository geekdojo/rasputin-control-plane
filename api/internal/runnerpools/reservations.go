package runnerpools

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// HeldReader is what the ledger needs of the holds (*Holds): the boards a
// running job holds, each with its reason. It takes and drops the holds'
// mutex, so the ledger calls it inside its transaction (the mutex is always
// innermost).
type HeldReader interface {
	Held() map[string]string
}

// LedgerDeps is everything a SQLLedger needs; every field is required. NewID
// mints an attempt's ULID, Now stamps the rows and the node generations, and
// Hold is how long a reservations call may wait for a change (above 0, at
// most 10 s).
type LedgerDeps struct {
	Store *Store
	Held  HeldReader
	NewID func() string
	Now   func() time.Time
	Hold  time.Duration
	Log   *slog.Logger
}

// MaxListHold bounds LedgerDeps.Hold: the coordinator's reservations call
// waits at most this long.
const MaxListHold = 10 * time.Second

// SQLLedger is the reservation ledger in rasputin.db
// (geekdojo/geekdojo-brain#1229). Every row change is one IMMEDIATE
// transaction that bumps the ledger's seq, and is signalled on the store's
// notifier after it commits.
type SQLLedger struct {
	d LedgerDeps
	// afterRead runs in List between its read and its wait; nil except in
	// the test that injects a commit there (TC-1229-20 (c)).
	afterRead func()
}

var _ Ledger = (*SQLLedger)(nil)

// NewLedger refuses a LedgerDeps with a nil field or a Hold out of range.
func NewLedger(d LedgerDeps) (*SQLLedger, error) {
	switch {
	case d.Store == nil:
		return nil, errors.New("runnerpools: NewLedger: Store is nil")
	case d.Held == nil:
		return nil, errors.New("runnerpools: NewLedger: Held is nil")
	case d.NewID == nil:
		return nil, errors.New("runnerpools: NewLedger: NewID is nil")
	case d.Now == nil:
		return nil, errors.New("runnerpools: NewLedger: Now is nil")
	case d.Hold <= 0 || d.Hold > MaxListHold:
		return nil, fmt.Errorf("runnerpools: NewLedger: Hold %s is not above 0 and at most %s", d.Hold, MaxListHold)
	case d.Log == nil:
		return nil, errors.New("runnerpools: NewLedger: Log is nil")
	}
	return &SQLLedger{d: d}, nil
}

// The ledger's refusal sentences.
const (
	msgAtLimit       = "The pool is at its running-job limit of %d."
	msgNoFreeBoard   = "The pool has no free eligible board."
	msgNoWorkerImage = "This app's runner-pool version has no worker image for %s, so the pool has no eligible board."
	msgRetireStarted = "Only a started runner can be retired."
)

// resRow is one ledger row.
type resRow struct {
	AttemptID, PoolID, AppID, NodeID, TargetKey, Phase string
	RefusalCode, CorrelationID, CleanupJobID           string
	NodeClean, StopRequested                           bool
	Generation, NodeGeneration                         uint64
	ComposeSHA256, Admission, JobID                    string
	RunnerID, ScaleSetID                               int64
}

// resCols is every column resRow scans, in scanRow's order.
const resCols = `attempt_id, pool_id, app_id, node_id, target_key, phase, refusal_code, correlation_id, cleanup_job_id,
    node_clean, stop_requested, generation, node_generation, compose_sha256, admission, job_id, runner_id, scale_set_id`

func scanRow(scan func(...any) error) (resRow, error) {
	var r resRow
	err := scan(&r.AttemptID, &r.PoolID, &r.AppID, &r.NodeID, &r.TargetKey, &r.Phase, &r.RefusalCode, &r.CorrelationID,
		&r.CleanupJobID, &r.NodeClean, &r.StopRequested, &r.Generation, &r.NodeGeneration, &r.ComposeSHA256, &r.Admission,
		&r.JobID, &r.RunnerID, &r.ScaleSetID)
	return r, err
}

// wire is r as the coordinator reads it. cleanup_job_id stays in the api.
func (r resRow) wire() proto.RunnerPoolReservation {
	return proto.RunnerPoolReservation{AttemptID: r.AttemptID, NodeID: r.NodeID, TargetKey: r.TargetKey, Phase: r.Phase,
		RefusalCode: r.RefusalCode, CorrelationID: r.CorrelationID, NodeClean: r.NodeClean, Generation: r.Generation,
		RunnerID: r.RunnerID, ScaleSetID: r.ScaleSetID}
}

// queryRows is every row q's statement (a complete literal SELECT of
// resCols) finds for args.
func queryRows(ctx context.Context, q querier, stmt string, args ...any) ([]resRow, error) {
	rows, err := q.QueryContext(ctx, stmt, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []resRow
	for rows.Next() {
		r, err := scanRow(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// The ledger's row reads, each a complete literal statement (SEC-INPUT).
const (
	rowByAttempt  = `SELECT ` + resCols + ` FROM runner_pool_reservations WHERE attempt_id = ?`
	rowsByPool    = `SELECT ` + resCols + ` FROM runner_pool_reservations WHERE pool_id = ? ORDER BY created_at, attempt_id`
	rowsUnfreed   = `SELECT ` + resCols + ` FROM runner_pool_reservations WHERE node_clean = 0 ORDER BY node_id`
	rowsStarting  = `SELECT ` + resCols + ` FROM runner_pool_reservations WHERE phase = 'starting' ORDER BY created_at, attempt_id`
	rowStartByJob = `SELECT ` + resCols + ` FROM runner_pool_reservations WHERE job_id = ? AND phase = 'starting'`
)

func rowByID(ctx context.Context, q querier, attemptID string) (resRow, bool, error) {
	r, err := scanRow(q.QueryRowContext(ctx, rowByAttempt, attemptID).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return resRow{}, false, nil
	}
	return r, err == nil, err
}

// unfreedByNode is every row with node_clean = 0, by its board.
func unfreedByNode(ctx context.Context, q querier) (map[string]resRow, error) {
	rows, err := queryRows(ctx, q, rowsUnfreed)
	if err != nil {
		return nil, err
	}
	out := make(map[string]resRow, len(rows))
	for _, r := range rows {
		out[r.NodeID] = r
	}
	return out, nil
}

// bumpSeq adds 1 to the ledger's seq in tx and returns it.
func bumpSeq(ctx context.Context, tx *sql.Tx) (uint64, error) {
	var seq uint64
	err := tx.QueryRowContext(ctx, `UPDATE runner_pool_ledger_seq SET seq = seq + 1 WHERE id = 1 RETURNING seq`).Scan(&seq)
	return seq, err
}

func readSeq(ctx context.Context, q querier) (uint64, error) {
	var seq uint64
	err := q.QueryRowContext(ctx, `SELECT seq FROM runner_pool_ledger_seq WHERE id = 1`).Scan(&seq)
	return seq, err
}

// nextNodeGeneration is node's next node generation: above every earlier one
// and at least now in Unix milliseconds, so it never goes backwards, even
// after the table is lost, once the clock has moved on.
func nextNodeGeneration(ctx context.Context, tx *sql.Tx, node string, now time.Time) (uint64, error) {
	var prev uint64
	err := tx.QueryRowContext(ctx, `SELECT generation FROM runner_pool_node_generations WHERE node_id = ?`, node).Scan(&prev)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	next := max(prev+1, uint64(now.UnixMilli()))
	if _, err := tx.ExecContext(ctx, `INSERT INTO runner_pool_node_generations (node_id, generation) VALUES (?, ?)
        ON CONFLICT (node_id) DO UPDATE SET generation = excluded.generation`, node, next); err != nil {
		return 0, err
	}
	return next, nil
}

// change is one committed row change, logged at INFO after the commit.
type change struct {
	event string
	row   resRow
	seq   uint64
}

// logChange logs c with every field the ledger's row records carry.
func logChange(ctx context.Context, log *slog.Logger, msg string, c change, extra ...slog.Attr) {
	attrs := []slog.Attr{
		slog.String("component", "runnerpools"),
		slog.String("event", c.event),
		slog.String("pool_id", c.row.PoolID),
		slog.String("attempt_id", c.row.AttemptID),
		slog.String("node_id", c.row.NodeID),
		slog.String("target_key", c.row.TargetKey),
		slog.String("phase", c.row.Phase),
		slog.Uint64("seq", c.seq),
		slog.Bool("node_clean", c.row.NodeClean),
	}
	if c.row.RefusalCode != "" {
		attrs = append(attrs, slog.String("refusal_code", c.row.RefusalCode))
	}
	if c.row.CorrelationID != "" {
		attrs = append(attrs, slog.String("correlation_id", c.row.CorrelationID))
	}
	if c.row.StopRequested {
		attrs = append(attrs, slog.Bool("stop_requested", true))
	}
	log.LogAttrs(ctx, slog.LevelInfo, msg, append(attrs, extra...)...)
}

// write runs fn in one IMMEDIATE transaction. fn returns the row changes it
// made and the error to return; a change commits the transaction (even with
// an error, which is then a refusal about a row fn changed), bumps seq once,
// signals the notifier and is logged. With no change the transaction is
// rolled back.
func (l *SQLLedger) write(ctx context.Context, msg string, fn func(tx *sql.Tx) ([]change, error)) (uint64, error) {
	tx, err := l.d.Store.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("runnerpools: ledger: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	changes, ferr := fn(tx)
	if len(changes) == 0 {
		if ferr == nil {
			seq, err := readSeq(ctx, tx)
			if err != nil {
				return 0, fmt.Errorf("runnerpools: ledger: %w", err)
			}
			return seq, nil
		}
		return 0, ferr
	}
	seq, err := bumpSeq(ctx, tx)
	if err != nil {
		return 0, fmt.Errorf("runnerpools: ledger: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("runnerpools: ledger: %w", err)
	}
	l.d.Store.note.signal()
	for _, c := range changes {
		c.seq = seq
		logChange(ctx, l.d.Log, msg, c)
	}
	return seq, ferr
}

// Eligible is the pool's eligible count: the candidates that are free now
// (no hold, no row with node_clean = 0 in any pool) plus every row of this
// pool, each counted once, read in one IMMEDIATE transaction; and why each
// candidate that is not free is not, when the reason is not this pool's own
// running job.
func (l *SQLLedger) Eligible(ctx context.Context, poolID string, candidates []string) (int, []Exclusion, error) {
	tx, err := l.d.Store.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, nil, fmt.Errorf("runnerpools: eligible: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var own int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM runner_pool_reservations WHERE pool_id = ?`, poolID).Scan(&own); err != nil {
		return 0, nil, fmt.Errorf("runnerpools: eligible: %w", err)
	}
	unfreed, err := unfreedByNode(ctx, tx)
	if err != nil {
		return 0, nil, fmt.Errorf("runnerpools: eligible: %w", err)
	}
	free, excl := freeBoards(poolID, candidates, l.d.Held.Held(), unfreed)
	return len(free) + own, excl, nil
}

// freeBoards is the candidates that are free, in order, and why each other
// is not, except a board this pool's own row holds, which its row counts.
func freeBoards(poolID string, candidates []string, held map[string]string, unfreed map[string]resRow) ([]string, []Exclusion) {
	var free []string
	var excl []Exclusion
	for _, id := range candidates {
		r, inUse := unfreed[id]
		switch {
		case held[id] != "":
			excl = append(excl, Exclusion{NodeID: id, Reason: notEligibleNow(id, held[id])})
		case inUse && r.RefusalCode == CodeCleanupUnresolved:
			excl = append(excl, Exclusion{NodeID: id, Reason: notEligibleNow(id, fmt.Sprintf(reasonUnresolved, r.CorrelationID))})
		case inUse && r.PoolID != poolID:
			excl = append(excl, Exclusion{NodeID: id, Reason: notEligibleNow(id, reasonOtherPool)})
		case inUse:
		default:
			free = append(free, id)
		}
	}
	return free, excl
}

// Reserve takes one board for the pool, in one IMMEDIATE transaction: the
// settings' generation and limit read again inside it, the limit counting
// every row of the pool, then the first candidate that is not held and has
// no unfreed row in any pool. The row is reserved, with its attempt, node
// generation and admission.
func (l *SQLLedger) Reserve(ctx context.Context, r ReserveRequest) (proto.RunnerPoolReservation, uint64, error) {
	set := r.Settings
	image, ok := workerImage(set.Binding, set.Arch)
	if !ok {
		return proto.RunnerPoolReservation{}, 0, refusal(proto.RunnerPoolNoEligibleNode, fmt.Sprintf(msgNoWorkerImage, set.Arch), "no worker image for "+set.Arch)
	}
	var out resRow
	seq, err := l.write(ctx, "runner reservation made", func(tx *sql.Tx) ([]change, error) {
		p, ok, err := readPool(ctx, tx, poolByPoolID, set.PoolID)
		switch {
		case err != nil:
			return nil, fmt.Errorf("runnerpools: reserve: %w", err)
		case !ok:
			return nil, refusal(proto.RunnerPoolUnbound, msgUnbound, "the pool no longer exists")
		case p.Generation != set.Generation:
			return nil, staleGeneration(p.Generation)
		case p.MaxRunning == 0:
			return nil, refusal(proto.RunnerPoolPaused, msgPaused, "the limit is 0")
		}
		var rows int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM runner_pool_reservations WHERE pool_id = ?`, p.ID).Scan(&rows); err != nil {
			return nil, fmt.Errorf("runnerpools: reserve: %w", err)
		}
		if rows >= p.MaxRunning {
			return nil, refusal(proto.RunnerPoolAtLimit, fmt.Sprintf(msgAtLimit, p.MaxRunning), "every row counts against the limit")
		}
		unfreed, err := unfreedByNode(ctx, tx)
		if err != nil {
			return nil, fmt.Errorf("runnerpools: reserve: %w", err)
		}
		free, _ := freeBoards(p.ID, r.Candidates, l.d.Held.Held(), unfreed)
		if len(free) == 0 {
			return nil, refusal(proto.RunnerPoolNoEligibleNode, msgNoFreeBoard, "no free eligible board")
		}
		now := l.d.Now()
		node, attempt := free[0], l.d.NewID()
		ngen, err := nextNodeGeneration(ctx, tx, node, now)
		if err != nil {
			return nil, fmt.Errorf("runnerpools: reserve: %w", err)
		}
		adm, err := json.Marshal(proto.RunnerWorkerAdmitCmd{Version: 1, NodeID: node, CorrelationID: attempt,
			Scope: proto.RunnerWorkerScope{PoolID: p.ID, Generation: ngen, AttemptID: attempt}, Image: image, Reach: normalReach(set.Reach)})
		if err != nil {
			return nil, fmt.Errorf("runnerpools: reserve: %w", err)
		}
		out = resRow{AttemptID: attempt, PoolID: p.ID, AppID: r.AppID, NodeID: node, TargetKey: r.TargetKey,
			Phase: proto.RunnerPoolPhaseReserved, Generation: p.Generation, NodeGeneration: ngen,
			ComposeSHA256: set.Binding.ComposeSHA256, Admission: string(adm)}
		if _, err := tx.ExecContext(ctx, `INSERT INTO runner_pool_reservations (attempt_id, pool_id, app_id, node_id, target_key, phase,
            generation, node_generation, compose_sha256, admission, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			out.AttemptID, out.PoolID, out.AppID, out.NodeID, out.TargetKey, out.Phase, out.Generation, out.NodeGeneration,
			out.ComposeSHA256, out.Admission, now.UnixMilli(), now.UnixMilli()); err != nil {
			return nil, fmt.Errorf("runnerpools: reserve: %w", err)
		}
		return []change{{event: "runnerpools.reserved", row: out}}, nil
	})
	if err != nil {
		return proto.RunnerPoolReservation{}, 0, err
	}
	return out.wire(), seq, nil
}

// StartRecord is what the attempt was reserved with.
func (l *SQLLedger) StartRecord(ctx context.Context, attemptID string) (StartRecord, error) {
	r, ok, err := rowByID(ctx, l.d.Store.db, attemptID)
	if err != nil {
		return StartRecord{}, fmt.Errorf("runnerpools: start record: %w", err)
	}
	if !ok {
		return StartRecord{}, ErrNoReservation
	}
	return r.startRecord()
}

func (r resRow) startRecord() (StartRecord, error) {
	var adm proto.RunnerWorkerAdmitCmd
	if err := json.Unmarshal([]byte(r.Admission), &adm); err != nil {
		return StartRecord{}, fmt.Errorf("runnerpools: the admission of %s: %w", r.AttemptID, err)
	}
	return StartRecord{PoolID: r.PoolID, NodeID: r.NodeID, TargetKey: r.TargetKey, JobID: r.JobID, Phase: r.Phase,
		ComposeSHA256: r.ComposeSHA256, Generation: r.Generation, Admission: adm}, nil
}

// Release gives a reservation back. A reserved row is deleted; a starting
// row answers starting; a releasing or retiring row is already on its way.
// A started, exited or start_refused row needs its runner removed first,
// which is geekdojo/geekdojo-brain#1229's release job, built after #1220
// lands: until then this control plane starts no runner (NoWorkerPath), so
// no such row exists, and one answers unsupported.
func (l *SQLLedger) Release(ctx context.Context, poolID, attemptID string) (uint64, error) {
	return l.write(ctx, "runner reservation released", func(tx *sql.Tx) ([]change, error) {
		r, ok, err := rowByID(ctx, tx, attemptID)
		switch {
		case err != nil:
			return nil, fmt.Errorf("runnerpools: release: %w", err)
		case !ok || r.PoolID != poolID:
			return nil, ErrNoReservation
		}
		switch r.Phase {
		case proto.RunnerPoolPhaseReserved:
			if _, err := tx.ExecContext(ctx, `DELETE FROM runner_pool_reservations WHERE attempt_id = ?`, attemptID); err != nil {
				return nil, fmt.Errorf("runnerpools: release: %w", err)
			}
			return []change{{event: "runnerpools.released", row: r}}, nil
		case proto.RunnerPoolPhaseStarting:
			return nil, ErrAlreadyStarting
		case proto.RunnerPoolPhaseReleasing, proto.RunnerPoolPhaseRetiring:
			return nil, nil
		}
		return nil, refusal(proto.RunnerPoolUnsupported, MsgUnsupported, "removing a started runner is not handled yet")
	})
}

// Retire removes a started runner: geekdojo/geekdojo-brain#1229's retire
// job, built after #1220 lands (see Release). A retiring row is already on
// its way; any other phase answers conflict.
func (l *SQLLedger) Retire(ctx context.Context, poolID, attemptID string) (uint64, error) {
	return l.write(ctx, "runner reservation retired", func(tx *sql.Tx) ([]change, error) {
		r, ok, err := rowByID(ctx, tx, attemptID)
		switch {
		case err != nil:
			return nil, fmt.Errorf("runnerpools: retire: %w", err)
		case !ok || r.PoolID != poolID:
			return nil, ErrNoReservation
		}
		switch r.Phase {
		case proto.RunnerPoolPhaseRetiring:
			return nil, nil
		case proto.RunnerPoolPhaseStarted:
			return nil, refusal(proto.RunnerPoolUnsupported, MsgUnsupported, "retiring a started runner is not handled yet")
		}
		return nil, refusal(proto.RunnerPoolConflict, msgRetireStarted, "the row is "+r.Phase)
	})
}

// List is every row of the pool and the ledger's seq, at once when seq is
// past afterSeq, else once a row changes, at Hold, or when ctx ends. It
// takes the change channel before it reads, and holds no connection while
// it waits.
func (l *SQLLedger) List(ctx context.Context, poolID string, afterSeq uint64) (uint64, []proto.RunnerPoolReservation, error) {
	hold := time.NewTimer(l.d.Hold)
	defer hold.Stop()
	for {
		ch := l.d.Store.note.changed()
		seq, rows, err := l.read(ctx, poolID)
		if err != nil {
			return 0, nil, err
		}
		if seq > afterSeq {
			return seq, rows, nil
		}
		if l.afterRead != nil {
			l.afterRead()
		}
		select {
		case <-ch:
		case <-hold.C:
			return seq, rows, nil
		case <-ctx.Done():
			return seq, rows, ctx.Err()
		}
	}
}

// read is the pool's rows and seq in one short read-only transaction.
func (l *SQLLedger) read(ctx context.Context, poolID string) (uint64, []proto.RunnerPoolReservation, error) {
	tx, err := l.d.Store.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return 0, nil, fmt.Errorf("runnerpools: reservations: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	seq, err := readSeq(ctx, tx)
	if err != nil {
		return 0, nil, fmt.Errorf("runnerpools: reservations: %w", err)
	}
	rows, err := queryRows(ctx, tx, rowsByPool, poolID)
	if err != nil {
		return 0, nil, fmt.Errorf("runnerpools: reservations: %w", err)
	}
	out := make([]proto.RunnerPoolReservation, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.wire())
	}
	return seq, out, nil
}
