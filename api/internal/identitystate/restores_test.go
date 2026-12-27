package identitystate

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"testing"

	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/osoutcome"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// listLedger answers ListAllJobsByKind with its jobs, newest first.
type listLedger struct {
	jobs []*jobs.Job
	err  error
	kind string
}

func (l *listLedger) ListAllJobsByKind(_ context.Context, kind string) ([]*jobs.Job, error) {
	l.kind = kind
	return l.jobs, l.err
}

func rollbackJob(t *testing.T, id, outcome string) *jobs.Job {
	t.Helper()
	spec, err := json.Marshal(osoutcome.Spec{Source: RollbackKind, Outcome: outcome})
	if err != nil {
		t.Fatal(err)
	}
	return &jobs.Job{ID: id, Kind: RollbackKind, Spec: spec}
}

// TC-1033-55: LatestRestore is the newest restored job, "" for none, and
// the ledger's error.
func TestRestores_TC1033_55_LatestRestore(t *testing.T) {
	for _, c := range []struct {
		name string
		jobs []*jobs.Job
		want string
	}{
		{"a restored job older than a current one", []*jobs.Job{rollbackJob(t, "rb-2", "current"), rollbackJob(t, "rb-1", "restored")}, "rb-1"},
		{"two restored jobs", []*jobs.Job{rollbackJob(t, "rb-2", "restored"), rollbackJob(t, "rb-1", "restored")}, "rb-2"},
		{"no restored job", []*jobs.Job{rollbackJob(t, "rb-1", "current"), rollbackJob(t, "rb-0", "refused")}, ""},
		{"an unparseable spec", []*jobs.Job{{ID: "rb-1", Kind: RollbackKind, Spec: json.RawMessage(`{"outcome":`)}}, ""},
		{"an empty ledger", nil, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := &listLedger{jobs: c.jobs}
			got, err := Restores{Ledger: l}.LatestRestore(t.Context())
			if err != nil || got != c.want || l.kind != RollbackKind {
				t.Errorf("LatestRestore = %q, %v over kind %q; want %q", got, err, l.kind, c.want)
			}
		})
	}
	down := errors.New("ledger locked")
	if got, err := (Restores{Ledger: &listLedger{err: down}}).LatestRestore(t.Context()); !errors.Is(err, down) || got != "" {
		t.Errorf("a ledger error: %q, %v", got, err)
	}
}

// TC-1033-56 (extends TC-979-15's TestState_OutcomesOncePerDatabaseRun):
// on a new database run, the outcome records are read before /health/ready
// in the same reading, so the restored job is in the ledger before Ready
// first returns nil; a second Ready in the run reads them no more.
func TestState_TC1033_56_RestoreRecordedBeforeReady(t *testing.T) {
	x := newFixture(t)
	var (
		mu    sync.Mutex
		order []string
	)
	note := func(s string) {
		mu.Lock()
		defer mu.Unlock()
		order = append(order, s)
	}
	log, _ := logkittest.New()
	d := x.deps(log, x.ledger)
	d.ReadRecords = func(context.Context) {
		note("ReadRecords")
		x.ledger.rollback(t, "restored", "")
	}
	d.Health = healthFunc(func(context.Context) (idclient.HealthReport, error) {
		note("Health")
		return idclient.HealthReport{Status: "UP"}, nil
	})
	m, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Ready(t.Context()); err != nil {
		t.Fatalf("Ready: %v", err)
	}
	restored := 0
	for _, j := range x.ledger.byKind(RollbackKind) {
		if rollbackOutcome(j) == "restored" {
			restored++
		}
	}
	if !slices.Equal(order, []string{"ReadRecords", "Health"}) || restored != 1 {
		t.Fatalf("order %v, %d restored jobs when Ready returned; want ReadRecords before Health and one job", order, restored)
	}
	if err := m.Ready(t.Context()); err != nil {
		t.Fatal(err)
	}
	if slices.Index(order[1:], "ReadRecords") >= 0 {
		t.Errorf("a second Ready in the same run read the records again: %v", order)
	}
}
