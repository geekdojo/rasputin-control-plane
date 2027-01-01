package bmc

import (
	"context"
	"database/sql"
	"encoding/json"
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
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/nats-io/nats.go"
	"github.com/oklog/ulid/v2"
)

type holdDeps struct{}

func (holdDeps) List(context.Context) ([]*apps.App, error) { return nil, nil }
func (holdDeps) Host(context.Context) (string, error)      { return "", nil }
func (holdDeps) Check(context.Context, *apps.App) (runnerpools.Binding, error) {
	return runnerpools.Binding{}, runnerpools.ErrNotRunnerPool
}

// realHolds is the real runner-pool holds over a real store, and a second
// handle on its database for the rows a later phase of the pool writes.
func realHolds(t *testing.T) (*runnerpools.Holds, *sql.DB) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rasputin.db")
	log := slog.New(slog.DiscardHandler)
	store, err := runnerpools.OpenStore(context.Background(), path, time.Now, log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	h, err := runnerpools.NewHolds(runnerpools.HoldsDeps{Store: store, Apps: holdDeps{}, BMC: holdDeps{}, Grant: holdDeps{}, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return h, db
}

func poolRow(t *testing.T, db *sql.DB, node, phase string) {
	t.Helper()
	if _, err := db.Exec(`INSERT INTO runner_pool_reservations (attempt_id, pool_id, app_id, node_id, target_key, phase,
        node_clean, generation, node_generation, compose_sha256, admission, created_at, updated_at)
        VALUES (?, 'pool-1', 'app-1', ?, 'group:1', ?, 0, 1, 1, '', '{}', 1, 1)`, ulid.Make().String(), node, phase); err != nil {
		t.Fatal(err)
	}
}

// failingHolds is holds whose read fails.
type failingHolds struct{ *runnerpools.Holds }

func (f failingHolds) HoldForBMC(ctx context.Context, node, jobID string) (map[string]runnerpools.BoardUse, error) {
	_, _ = f.Holds.HoldForBMC(ctx, node, jobID)
	return nil, errors.New("database is locked")
}

// TC-1229-39 (a, b, e, g, h, j): bmc.configure holds the new host from
// validate to its end.
func TestConfigure_TC1229_39_Hold(t *testing.T) {
	for _, c := range []struct {
		name    string
		row     string // a row on host-1 before the job
		ack     bool   // the push succeeds
		failing bool   // the hold's read fails
		nilHold bool
	}{
		{name: "(a) a free host", ack: true},
		{name: "(b) a reserved row", row: "reserved", ack: true},
		{name: "(h) a failed push", ack: false},
		{name: "(e) a store error", ack: true, failing: true},
		{name: "(j) no holds", ack: true, nilHold: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			inv := newInvStore(t)
			insertNode(t, f, inv, "host-1")
			insertNode(t, f, inv, "node-1")
			st, _ := setupStoreAt(t)
			h, db := realHolds(t)
			if c.row != "" {
				poolRow(t, db, "host-1", c.row)
			}
			var pushes atomic.Int32
			var heldAtPush string
			var rowsAtPush int
			sub, err := f.nc.Subscribe(proto.BMCConfigureSubject("host-1"), func(m *nats.Msg) {
				pushes.Add(1)
				heldAtPush = h.Held()["host-1"]
				_ = db.QueryRow(`SELECT COUNT(*) FROM runner_pool_reservations`).Scan(&rowsAtPush)
				var cmd proto.BMCConfigureCmd
				_ = json.Unmarshal(m.Data, &cmd)
				ack, _ := json.Marshal(proto.BMCConfigureAck{OK: c.ack, ConfigHash: cmd.ConfigHash, Detail: "refused"})
				_ = m.Respond(ack)
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = sub.Unsubscribe() })
			var holds PoolHolds = h
			switch {
			case c.failing:
				holds = failingHolds{h}
			case c.nilHold:
				holds = nil
			}
			jst, err := jobs.OpenStore(f.ctx, filepath.Join(t.TempDir(), "jobs.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = jst.Close() })
			runner := jobs.NewRunner(jst, f.nc)
			runner.Register(ConfigureWorkflow(f.svc, inv, st, NewSessionManager(f.svc), nil, holds))
			j, err := runner.Submit(f.ctx, "bmc.configure", ConfigureSpec{Kind: "mock", HostNodeID: "host-1",
				Config: json.RawMessage(`{"targets":["node-1"]}`), ConfigHash: "h"}, "test")
			if err != nil {
				t.Fatal(err)
			}
			runner.Wait()
			done, _ := jst.GetJob(f.ctx, j.ID)
			switch {
			case c.failing:
				want := "The control plane could not check whether a CI job is running on host-1; nothing was changed. Try again."
				if done.Status != jobs.StatusFailed || done.Error == "" || pushes.Load() != 0 {
					t.Errorf("TC-1229-39(e) job %s %q, %d pushes", done.Status, done.Error, pushes.Load())
				} else if !strings.Contains(done.Error, want) {
					t.Errorf("TC-1229-39(e) error %q, want %q", done.Error, want)
				}
			case c.nilHold:
				if done.Status != jobs.StatusSucceeded || pushes.Load() != 1 {
					t.Errorf("TC-1229-39(j) job %s %q", done.Status, done.Error)
				}
			default:
				if pushes.Load() != 1 || heldAtPush != "it is becoming the BMC host" || rowsAtPush != 0 {
					t.Errorf("TC-1229-39 %s: %d pushes, held at push %q (TC-1229-39(g)), rows at push %d", c.name, pushes.Load(), heldAtPush, rowsAtPush)
				}
				if (done.Status == jobs.StatusSucceeded) != c.ack {
					t.Errorf("TC-1229-39 %s: job %s %q", c.name, done.Status, done.Error)
				}
			}
			if len(h.Held()) != 0 {
				t.Errorf("TC-1229-39(h) %s: held after the job %v", c.name, h.Held())
			}
		})
	}
	t.Run("(h) a restart-failed job", func(t *testing.T) {
		f := newFixture(t)
		h, _ := realHolds(t)
		jst, err := jobs.OpenStore(f.ctx, filepath.Join(t.TempDir(), "jobs.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = jst.Close() })
		if err := jst.CreateJob(f.ctx, &jobs.Job{ID: "orphan", Kind: "bmc.configure", Spec: json.RawMessage(`{}`),
			Status: jobs.StatusRunning, CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		_, _ = h.HoldForBMC(f.ctx, "host-1", "orphan")
		runner := jobs.NewRunner(jst, f.nc)
		runner.Register(ConfigureWorkflow(f.svc, newInvStore(t), newSetupStore(t), NewSessionManager(f.svc), nil, h))
		if err := runner.Recover(f.ctx); err != nil {
			t.Fatal(err)
		}
		runner.Wait()
		if len(h.Held()) != 0 {
			t.Errorf("TC-1229-39(h) held after Recover %v", h.Held())
		}
	})
}
