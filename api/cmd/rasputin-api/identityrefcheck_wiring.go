package main

import (
	"errors"
	"fmt"
	"log/slog"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/converge"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/move"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/refcheck"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identitystate"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/scheduler"
)

// identity.reference_check (geekdojo/geekdojo-brain#1010, Identity 5.7),
// under keycloak only: once per api process, on the first ready reading of
// the identity service, it names every account this cluster's records still
// name that sign-in no longer holds. Its trigger is read on the identity
// check's cadence (storeAuditCheckEvery, K03).

// identityRefCheckDeps is what the wiring takes from main.
type identityRefCheckDeps struct {
	mode         string
	monitor      *identitystate.Monitor
	ledger       *jobs.Store
	designations *accounts.Designations
	moves        *move.Store
	removed      refcheck.Removed
	persons      *accounts.Users
	log          *slog.Logger
}

// identityRefCheck is what identityRefCheckWiring built; empty outside
// keycloak.
type identityRefCheck struct {
	workflow *jobs.Workflow
	entry    *scheduler.Entry
}

// register registers identity.reference_check, a System job.
func (w identityRefCheck) register(r interface{ Register(jobs.Workflow) }) {
	if w.workflow != nil {
		r.Register(*w.workflow)
	}
}

// identityRefCheckWiring builds the check and its trigger under keycloak. It
// does no I/O. An error is a programming error, which main treats as fatal.
func identityRefCheckWiring(d identityRefCheckDeps) (identityRefCheck, error) {
	if d.mode != identityModeKeycloak {
		return identityRefCheck{}, nil
	}
	if d.monitor == nil || d.ledger == nil || d.designations == nil || d.moves == nil || d.removed == nil ||
		d.persons == nil || d.log == nil {
		return identityRefCheck{}, errors.New("identity reference check: a collaborator is nil under keycloak")
	}
	c, err := refcheck.New(refcheck.Deps{Designations: d.designations, Moves: d.moves, Removed: d.removed,
		Persons: d.persons, Log: d.log, StepTimeout: identityRealmStepTimeout})
	if err != nil {
		return identityRefCheck{}, fmt.Errorf("identity reference check: %w", err)
	}
	trig, err := converge.NewTrigger(converge.TriggerDeps{
		Kind: refcheck.Kind, Ready: d.monitor, Ledger: d.ledger, Cond: c.Cond, CondErrLevel: slog.LevelWarn, Log: d.log,
	})
	if err != nil {
		return identityRefCheck{}, fmt.Errorf("identity reference check: %w", err)
	}
	wf := c.Workflow()
	return identityRefCheck{workflow: &wf, entry: &scheduler.Entry{Kind: refcheck.Kind, Interval: storeAuditCheckEvery, Due: trig.Due}}, nil
}
