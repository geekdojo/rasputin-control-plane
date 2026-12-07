package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"

	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore/aliastune"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
)

// The secret store's cert-mount tune (geekdojo/geekdojo-brain#1173): under
// openbao, the api sets case_sensitive_alias=true on the store's auth/cert
// mount as rasputin-app-cert-tune, over a leaf and client of its own. The
// job is submitted once per process by aliastune.Gate, when the store reads
// ready and the tune leaf is usable. Under the mock or off nothing is wired:
// no leaf, no kind, no gate.
//
// It is wired in two halves, because its two facts come from two places main
// builds far apart. wireSecretStore builds the gate with the leaf, so the
// leaf's reload can report a fresh mint, and startLeafSweep's report can be
// read before the job runner exists. aliasTuneWiring then registers the job
// with the runner, hands the runner to the gate's submit, and puts the gate
// behind the store's first-ready check. No submit can come before that: the
// store-ready fact is only ever recorded by that check, which the first-ready
// coordinator runs after main arms it, after this wiring.

// certTune is the tune's gate and the runner its submit uses.
type certTune struct {
	gate *aliastune.Gate

	mu     sync.Mutex
	runner rollbackRunner // set once by aliasTuneWiring
}

// newCertTune builds the gate, with a submit that refuses until the runner is
// handed over.
func newCertTune(log *slog.Logger) (*certTune, error) {
	ct := &certTune{}
	gate, err := aliastune.NewGate(aliastune.GateDeps{Submit: ct.submit, Log: log})
	if err != nil {
		return nil, err
	}
	ct.gate = gate
	return ct, nil
}

// submit submits the tune job through the runner aliasTuneWiring handed over.
func (c *certTune) submit(ctx context.Context) error {
	c.mu.Lock()
	r := c.runner
	c.mu.Unlock()
	if r == nil {
		return errors.New("the job runner is not wired")
	}
	_, err := r.Submit(ctx, aliastune.Kind, nil, storeRollbackCreatedBy)
	return err
}

// aliasTuneWiring registers the tune job and returns the store's first-ready
// check: check, then the gate's store-ready fact, so the reference check is
// submitted first and a refused tune submit cannot touch it. Outside openbao
// it registers nothing and returns check unchanged.
func aliasTuneWiring(w storeWiring, runner rollbackRunner, check func(context.Context), log *slog.Logger) (func(context.Context), error) {
	if w.mode != storeModeOpenBao {
		return check, nil
	}
	switch {
	case w.tune == nil || w.tuneClient == nil:
		return nil, errors.New("cert tune: the gate or the tune client is nil under openbao")
	case runner == nil || check == nil || log == nil:
		return nil, errors.New("cert tune: a collaborator is nil")
	}
	wf, err := aliastune.Workflow(aliastune.Deps{Login: w.tuneClient, Tuner: w.tuneClient, Log: log})
	if err != nil {
		return nil, fmt.Errorf("cert tune: %w", err)
	}
	runner.Register(wf)
	w.tune.mu.Lock()
	w.tune.runner = runner
	w.tune.mu.Unlock()
	gate := w.tune.gate
	return func(ctx context.Context) {
		check(ctx)
		gate.StoreReady(ctx)
	}, nil
}

// watchCertTuneLeaf reads the startup sweep's one report and records the
// leaf-usable fact unless the sweep failed the tune leaf. A failed leaf waits
// for a later sweep's fresh mint, whose reload records the fact; the mint
// failure itself is in the sweep's records. A report cut short by shutdown
// records nothing. It does nothing outside openbao (tune nil).
func watchCertTuneLeaf(ctx context.Context, report <-chan tlsca.LeafSweepReport, tune *certTune, log *slog.Logger) {
	if tune == nil || report == nil {
		return
	}
	rep, ok := <-report
	if !ok || ctx.Err() != nil {
		return
	}
	if slices.Contains(rep.Failed, storeCertTuneLeafName) {
		log.LogAttrs(ctx, slog.LevelInfo, "secret store cert sign-in tune waits for its leaf",
			slog.String("component", "secretstore"), slog.String("event", "secretstore.cert_alias_tune_waiting"),
			slog.String("reason", "its certificate was not minted"))
		return
	}
	tune.gate.LeafUsable(ctx)
}
