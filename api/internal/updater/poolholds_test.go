package updater

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerpools"
	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerstart"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/oklog/ulid/v2"
	_ "modernc.org/sqlite"
)

// poolHolds is the real runner-pool holds over a real store, for the fleet
// hold's tests (geekdojo/geekdojo-brain#1229). Rows a later phase of the
// pool writes are put in with SQL, as the cleanup job would leave them.
type poolHolds struct {
	*runnerpools.Holds
	t      *testing.T
	db     *sql.DB
	log    *logCapture
	td     *stopTeardown
	runner *jobs.Runner
}

// stopTeardown is the cleanup's Teardown here: Stop frees the board with
// the registration still busy at GitHub, so the row stays counted.
type stopTeardown struct{ stops atomic.Int32 }

func (s *stopTeardown) Stop(context.Context, runnerstart.TeardownRequest) (runnerstart.TeardownResult, error) {
	s.stops.Add(1)
	return runnerstart.TeardownResult{NodeClean: true, RegistrationBusy: true}, nil
}
func (*stopTeardown) Release(context.Context, runnerstart.TeardownRequest) (runnerstart.TeardownResult, error) {
	return runnerstart.TeardownResult{}, errors.New("not in these tests")
}
func (*stopTeardown) Retire(context.Context, runnerstart.TeardownRequest) (runnerstart.TeardownResult, error) {
	return runnerstart.TeardownResult{}, errors.New("not in these tests")
}
func (*stopTeardown) RemoveRegistration(context.Context, runnerstart.TeardownRequest) (runnerstart.TeardownResult, error) {
	return runnerstart.TeardownResult{RegistrationBusy: true}, nil
}
func (*stopTeardown) List(context.Context, string) ([]proto.RunnerWorkerOwned, error) {
	return nil, nil
}
func (*stopTeardown) DecodeExited(string, []byte) (runnerstart.ExitReport, error) {
	return runnerstart.ExitReport{}, errors.New("not in these tests")
}

type noApps struct{}

func (noApps) List(context.Context) ([]*apps.App, error) { return nil, nil }

type noBMCHost struct{}

func (noBMCHost) Host(context.Context) (string, error) { return "", nil }

func (noBMCHost) FormerHosts(context.Context) ([]string, error) { return nil, nil }

type noGrant struct{}

func (noGrant) Check(context.Context, *apps.App) (runnerpools.Binding, error) {
	return runnerpools.Binding{}, runnerpools.ErrNotRunnerPool
}

func newPoolHolds(t *testing.T) *poolHolds {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "rasputin.db")
	lc := &logCapture{}
	store, err := runnerpools.OpenStore(ctx, path, time.Now, lc.logger())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	jst, err := jobs.OpenStore(ctx, filepath.Join(t.TempDir(), "cleanup-jobs.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = jst.Close() })
	runner := jobs.NewRunner(jst, nil)
	td := &stopTeardown{}
	cleanup, err := runnerpools.NewCleanup(runnerpools.CleanupDeps{Ledger: store, Jobs: runner, JobStatus: jst, Teardown: td, Log: lc.logger()})
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range cleanup.Workflows() {
		runner.Register(w)
	}
	t.Cleanup(runner.Wait)
	h, err := runnerpools.NewHolds(runnerpools.HoldsDeps{Store: store, Apps: noApps{}, BMC: noBMCHost{}, Grant: noGrant{}, Stop: cleanup, Log: lc.logger()})
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return &poolHolds{Holds: h, t: t, db: db, log: lc, td: td, runner: runner}
}

// row puts an unfreed pool row in phase on node, with code and corr.
func (p *poolHolds) row(node, phase, code, corr string) {
	p.t.Helper()
	if _, err := p.db.Exec(`INSERT INTO runner_pool_reservations (attempt_id, pool_id, app_id, node_id, target_key, phase,
        refusal_code, correlation_id, node_clean, generation, node_generation, compose_sha256, admission, created_at, updated_at)
        VALUES (?, 'pool-1', 'app-1', ?, 'group:1', ?, ?, ?, 0, 1, 1, '', '{}', 1, 1)`, ulid.Make().String(), node, phase, code, corr); err != nil {
		p.t.Fatal(err)
	}
}

// free marks node's row freed, as the cleanup job does once the board is
// verified clean, and signals the change the way any ledger commit does:
// a release of a hold nobody has signals Changed.
func (p *poolHolds) free(node string) {
	p.t.Helper()
	if _, err := p.db.Exec(`UPDATE runner_pool_reservations SET node_clean = 1 WHERE node_id = ?`, node); err != nil {
		p.t.Fatal(err)
	}
	p.Release("test-signal")
}

// lockDB holds rasputin.db's write lock until the returned func is called.
func (p *poolHolds) lockDB() func() {
	p.t.Helper()
	tx, err := p.db.Begin()
	if err != nil {
		p.t.Fatal(err)
	}
	if _, err := tx.Exec(`BEGIN IMMEDIATE`); err != nil && !strings.Contains(err.Error(), "within a transaction") {
		p.t.Fatal(err)
	}
	if _, err := tx.Exec(`UPDATE runner_pool_ledger_seq SET seq = seq WHERE id = 1`); err != nil {
		p.t.Fatal(err)
	}
	return func() { _ = tx.Rollback() }
}

func (c *logCapture) logger() *slog.Logger { return slog.New(c) }

// events is the attributes of every record of event, with its level.
func (c *logCapture) events(event string) []map[string]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []map[string]string
	for _, r := range c.recs {
		attrs := map[string]string{"level": r.Level.String()}
		r.Attrs(func(a slog.Attr) bool { attrs[a.Key] = a.Value.String(); return true })
		if attrs["event"] == event {
			out = append(out, attrs)
		}
	}
	return out
}
