package main

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh"
	"github.com/geekdojo/rasputin-control-plane/api/internal/obs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/storage"
)

// The audit record's wiring (geekdojo/geekdojo-brain#322; audit-record.md
// §4.6): one audit.Store over rasputin.db and one audit.Recorder over it,
// which main passes to the runner, the api server, break-glass and the
// restore reconciler; the restored record; and the history metric's gauges.

// openAudit opens audit_records in the database at dbPath and builds the one
// Recorder over it, with AR §9's caps.
func openAudit(ctx context.Context, dbPath string, logger *slog.Logger) (*audit.Store, *audit.Recorder, error) {
	st, err := audit.OpenStore(ctx, dbPath, time.Now, logger)
	if err != nil {
		return nil, nil, fmt.Errorf("audit store: %w", err)
	}
	rec, err := audit.NewRecorder(audit.RecorderDeps{Store: st, Now: time.Now, Log: logger,
		Tailnet: mesh.TailnetPrefixes, Caps: audit.DefaultCaps})
	if err != nil {
		_ = st.Close()
		return nil, nil, fmt.Errorf("audit recorder: %w", err)
	}
	return st, rec, nil
}

// restoredRecorder writes one audit record (*audit.Recorder).
type restoredRecorder interface {
	Record(ctx context.Context, r audit.Record) error
}

// recordRestored writes the restored record of the restore rep this start
// applied (AR §10): it names the generation the database rolled back to, and
// the gap is from the generation's time to now. Its id is the restore's own,
// so a second start writes nothing. A failure is logged by the Recorder, and
// the boot goes on: the restore is applied either way.
func recordRestored(ctx context.Context, rec restoredRecorder, rep *storage.RestoreReport) {
	if rep == nil {
		return
	}
	_ = rec.Record(ctx, audit.Record{ // best effort; the Recorder logged a failure
		ID: "restore:" + rep.ID, Class: audit.ClassRestored, Outcome: audit.OutcomeSucceeded, Actor: audit.ActorSystem,
		Action: "backup.restore", Ref: rep.ID, TargetKind: "generation", TargetID: rep.GenerationID,
		Detail: audit.RestoredDetail{Generation: rep.GenerationID, GenerationCreatedAt: rep.GenerationCreatedAt.UnixMilli(),
			RestoreID: rep.ID},
	})
}

// historyCounts is the Recorder's per-class count (*audit.Recorder).
type historyCounts interface {
	ClassCounts() []audit.ClassCount
}

// historyGauges are one identity_history_events_total gauge per fixed class,
// labelled with the class's name only.
func historyGauges(c historyCounts) []obs.IdentityGauge {
	out := make([]obs.IdentityGauge, 0, len(audit.Classes))
	for _, class := range audit.Classes {
		out = append(out, obs.IdentityGauge{
			Name: obs.MetricIdentityHistoryEvents, Labels: []obs.Label{{Name: "class", Value: string(class)}},
			Read: func() (float64, bool) {
				for _, cc := range c.ClassCounts() {
					if cc.Class == class {
						return float64(cc.Count), true
					}
				}
				return 0, false
			},
		})
	}
	return out
}
