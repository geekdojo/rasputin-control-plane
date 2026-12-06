package move

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	natsserver "github.com/nats-io/nats-server/v2/test"
	"github.com/nats-io/nats.go"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/breakglass"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

type noApps struct{}

func (noApps) AppFacts(context.Context, string, string) (authz.AppFacts, error) {
	return authz.AppFacts{}, authz.ErrNoApp
}

// ledgerRig is the move on a real job store and runner, decided by the
// kind table.
type ledgerRig struct {
	*world
	ledger *jobs.Store
	runner *jobs.Runner
}

func newLedgerRig(t *testing.T) *ledgerRig {
	t.Helper()
	w := newWorld(t)
	ledger, err := jobs.OpenStore(t.Context(), w.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ledger.Close() })
	srv := natsserver.RunRandClientPortServer()
	t.Cleanup(srv.Shutdown)
	nc, err := nats.Connect(srv.ClientURL())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	kp, err := authz.NewKindPolicy(noApps{})
	if err != nil {
		t.Fatal(err)
	}
	runner, err := jobs.NewAuthorizedRunner(ledger, nc, kp)
	if err != nil {
		t.Fatal(err)
	}
	runner.Register(w.mover.Workflow())
	return &ledgerRig{world: w, ledger: ledger, runner: runner}
}

func (r *ledgerRig) moves(t *testing.T) []*jobs.Job {
	t.Helper()
	js, err := r.ledger.ListJobsByKind(t.Context(), Kind, 100)
	if err != nil {
		t.Fatal(err)
	}
	return js
}

// TC-1004-21, as geekdojo/geekdojo-brain#1010 leaves it: the move is the
// system's alone. Over a real job store and the real kind table, the
// system's run succeeds, and a repair session's submission, in C9's state,
// is refused as system_only with no job row: the C9 re-run is retired.
func TestLedger_TC1004_21(t *testing.T) {
	ctx := t.Context()
	r := newLedgerRig(t)
	r.addOld(t, 1, "alice", 1)
	if _, err := r.runner.SubmitRawSpec(ctx, Kind, json.RawMessage(`{}`), "scheduler"); err != nil {
		t.Fatal(err)
	}
	r.runner.Wait()
	r.realm = map[string]accounts.Account{} // C9
	_, err := r.runner.SubmitFor(ctx, breakglass.Session{}.Submitter(), Kind, Spec{}, nil)
	var kr *authz.KindRefusal
	if !errors.As(err, &kr) || kr.Code != authz.CodeSystemOnly {
		t.Errorf("a repair session's move: %v, want system_only", err)
	}
	js := r.moves(t)
	if len(js) != 1 || js[0].Status != jobs.StatusSucceeded || js[0].CreatedBy != "scheduler" {
		t.Fatalf("move jobs %+v, want the system's one", js)
	}
}
