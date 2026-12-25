package main

import (
	"context"
	"crypto/x509"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/appsecret"
	"github.com/geekdojo/rasputin-control-plane/api/internal/osoutcome"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore/aliastune"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore/sealrotate"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore/storemigrate"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca/tlscatest"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// The cert-mount tune's wiring (geekdojo/geekdojo-brain#1173).

const (
	refCheckSubmit = appsecret.ReferenceCheckKind + " by " + storeRollbackCreatedBy
	tuneSubmit     = aliastune.Kind + " by " + storeRollbackCreatedBy
	migrateSubmit  = storemigrate.Kind + " by " + storemigrate.CreatedBy
)

// tuneStore is the openbao store wiring on a fresh data dir, unswept.
func tuneStore(t *testing.T, backend string, log *slog.Logger) (storeWiring, string) {
	t.Helper()
	dataDir := t.TempDir()
	w, err := wireSecretStore(t.Context(), log, backend, defaultSecretStoreAddr,
		ensureStoreCA(t, t.TempDir(), tlscatest.Deps()), dataDir, (&recordedRun{}).run, noRestartHook)
	if err != nil {
		t.Fatal(err)
	}
	return w, dataDir
}

// countingCheck is a stand-in first-ready check that submits the reference
// check through run, as storeRollback.check does.
func countingCheck(run *fakeRollbackRunner) (func(context.Context), *atomic.Int32) {
	var n atomic.Int32
	return func(ctx context.Context) {
		n.Add(1)
		_, _ = run.Submit(ctx, appsecret.ReferenceCheckKind, nil, storeRollbackCreatedBy)
	}, &n
}

func submitted(run *fakeRollbackRunner) []string {
	run.mu.Lock()
	defer run.mu.Unlock()
	return slices.Clone(run.submitted)
}

// TC-1173-13 (F-1173-08): under openbao the tune leaf is registered with CN
// rasputin-app-cert-tune and clientAuth, minted after openbao-server, with a
// client of its own, and the kind is registered; under the mock, unset, or a
// refused setting there is no leaf, no kind, no gate and no submit.
func TestCertTuneWiring_ByMode(t *testing.T) {
	t.Run("openbao", func(t *testing.T) {
		log, _ := logkittest.New()
		w, dataDir := tuneStore(t, storeModeOpenBao, log)
		if w.tune == nil || w.tuneClient == nil || w.tuneClient == w.client {
			t.Fatalf("tune %v, tune client %p (store client %p): want a gate and a client of its own", w.tune, w.tuneClient, w.client)
		}
		if lg, ok := w.keyLogin.(*secretstore.Client); ok && lg == w.tuneClient {
			t.Error("the tune client is the key client")
		}
		rep := w.sweeper.Sweep(t.Context(), nil)
		order := rep.Renewed
		srv, tune := slices.Index(order, storeServerLeafName), slices.Index(order, storeCertTuneLeafName)
		if srv < 0 || tune < 0 || tune < srv {
			t.Errorf("mint order %v: want %s after %s", order, storeCertTuneLeafName, storeServerLeafName)
		}
		leaf := parseLeaf(t, filepath.Join(dataDir, "tls", storeCertTuneLeafName, "leaf.pem"))
		if leaf.Subject.CommonName != "rasputin-app-cert-tune" || !slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}) {
			t.Errorf("tune leaf CN %q EKU %v, want rasputin-app-cert-tune and clientAuth only", leaf.Subject.CommonName, leaf.ExtKeyUsage)
		}
		run := newFakeRollbackRunner()
		check, _ := countingCheck(run)
		if _, err := aliasTuneWiring(w, run, check, log); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(run.registered, []string{aliastune.Kind}) {
			t.Errorf("registered %v, want [%s]", run.registered, aliastune.Kind)
		}
		if wf := run.workflows[aliastune.Kind]; !wf.System {
			t.Error("the tune workflow is not a system kind")
		}
	})
	for name, backend := range map[string]string{"mock": storeModeMock, "unset": "", "refused": "Openbao"} {
		t.Run(name, func(t *testing.T) {
			log, _ := logkittest.New()
			w, _ := tuneStore(t, backend, log)
			if w.tune != nil || w.tuneClient != nil || slices.Contains(w.registeredNames(), storeCertTuneLeafName) {
				t.Fatalf("tune %v, client %v, leaves %v: want none", w.tune, w.tuneClient, w.registeredNames())
			}
			run := newFakeRollbackRunner()
			var calls atomic.Int32
			check := func(context.Context) { calls.Add(1) }
			got, err := aliasTuneWiring(w, run, check, log)
			if err != nil {
				t.Fatal(err)
			}
			got(t.Context())
			if reg, sub := run.counts(); reg != 0 || sub != 0 || calls.Load() != 1 {
				t.Errorf("registered %d, submitted %d, check ran %d; want 0, 0, the check unchanged once", reg, sub, calls.Load())
			}
			// watchCertTuneLeaf with no gate reads nothing and does nothing.
			ch := make(chan tlsca.LeafSweepReport, 1)
			ch <- tlsca.LeafSweepReport{}
			watchCertTuneLeaf(t.Context(), ch, w.tune, log)
			if len(ch) != 1 {
				t.Error("the report was read with no gate")
			}
		})
	}
	t.Run("refusals", func(t *testing.T) {
		log, _ := logkittest.New()
		w, _ := tuneStore(t, storeModeOpenBao, log)
		run := newFakeRollbackRunner()
		check, _ := countingCheck(run)
		for name, call := range map[string]func() error{
			"nil runner": func() error { _, err := aliasTuneWiring(w, nil, check, log); return err },
			"nil check":  func() error { _, err := aliasTuneWiring(w, run, nil, log); return err },
			"nil log":    func() error { _, err := aliasTuneWiring(w, run, check, nil); return err },
			"no gate": func() error {
				w2 := w
				w2.tune = nil
				_, err := aliasTuneWiring(w2, run, check, log)
				return err
			},
		} {
			if err := call(); err == nil {
				t.Errorf("%s was accepted", name)
			}
		}
		if reg, _ := run.counts(); reg != 0 {
			t.Errorf("a refused wiring registered %d workflow(s)", reg)
		}
	})
}

// TC-1173-14 (F-1173-01), the wiring's two leaf facts: a startup report
// that failed the tune leaf records no fact and logs the waiting record, and
// a later sweep's fresh mint opens the gate through the leaf's reload; a
// report that did not fail it records the fact, whether the leaf was already
// usable or freshly minted, and the submit count stays one.
func TestCertTuneWiring_LeafFacts(t *testing.T) {
	wired := func(t *testing.T) (storeWiring, *fakeRollbackRunner, func(context.Context), *logkittest.Recorder, *slog.Logger) {
		t.Helper()
		log, rec := logkittest.New()
		w, _ := tuneStore(t, storeModeOpenBao, log)
		run := newFakeRollbackRunner()
		check, _ := countingCheck(run)
		composed, err := aliasTuneWiring(w, run, check, log)
		if err != nil {
			t.Fatal(err)
		}
		return w, run, composed, rec, log
	}
	tunes := func(run *fakeRollbackRunner) int {
		n := 0
		for _, s := range submitted(run) {
			if s == tuneSubmit {
				n++
			}
		}
		return n
	}

	t.Run("startup report failed the leaf, a later sweep mints it", func(t *testing.T) {
		w, run, composed, rec, log := wired(t)
		composed(t.Context()) // the store reads ready
		ch := make(chan tlsca.LeafSweepReport, 1)
		ch <- tlsca.LeafSweepReport{Failed: []string{storeCertTuneLeafName}}
		watchCertTuneLeaf(t.Context(), ch, w.tune, log)
		if n := tunes(run); n != 0 {
			t.Fatalf("%d tune submits with the leaf failed, want 0", n)
		}
		waiting := rec.Matching(slog.LevelInfo, "waits for its leaf")
		if len(waiting) != 1 {
			t.Fatalf("%d waiting records, want 1:\n%s", len(waiting), rec.Text())
		}
		if ev, _ := logkittest.Attr(waiting[0], "event"); ev != "secretstore.cert_alias_tune_waiting" {
			t.Errorf("waiting record event %q", ev)
		}
		if len(rec.AtLevel(slog.LevelError)) != 0 {
			t.Errorf("a waiting tune logged an ERROR:\n%s", rec.Text())
		}
		rep := w.sweeper.Sweep(t.Context(), nil) // the later sweep: a fresh mint, its reload
		if !slices.Contains(rep.Reloaded, storeCertTuneLeafName) {
			t.Fatalf("report %+v, want the tune leaf reloaded", rep)
		}
		if n := tunes(run); n != 1 {
			t.Fatalf("%d tune submits after the fresh mint, want 1", n)
		}
	})
	t.Run("leaf already usable at start", func(t *testing.T) {
		w, run, composed, _, log := wired(t)
		ch := make(chan tlsca.LeafSweepReport, 1)
		ch <- tlsca.LeafSweepReport{Checked: 5} // nothing renewed, nothing failed
		watchCertTuneLeaf(t.Context(), ch, w.tune, log)
		if n := tunes(run); n != 0 {
			t.Fatalf("%d tune submits before the store is ready", n)
		}
		composed(t.Context())
		if got := submitted(run); !slices.Equal(got, []string{refCheckSubmit, tuneSubmit}) {
			t.Fatalf("submitted %v, want the check then the tune", got)
		}
	})
	t.Run("fresh mint at start: reload and report both record the fact", func(t *testing.T) {
		w, run, composed, _, log := wired(t)
		done := startLeafSweep(t.Context(), w.sweeper, log, "secretstore")
		watchCertTuneLeaf(t.Context(), done, w.tune, log)
		composed(t.Context())
		composed(t.Context())
		if n := tunes(run); n != 1 {
			t.Fatalf("%d tune submits, want 1", n)
		}
	})
	t.Run("a closed or cancelled report records nothing", func(t *testing.T) {
		w, run, composed, _, log := wired(t)
		ch := make(chan tlsca.LeafSweepReport)
		close(ch)
		watchCertTuneLeaf(t.Context(), ch, w.tune, log)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		ch2 := make(chan tlsca.LeafSweepReport, 1)
		ch2 <- tlsca.LeafSweepReport{}
		watchCertTuneLeaf(ctx, ch2, w.tune, log)
		composed(t.Context())
		if n := tunes(run); n != 0 {
			t.Fatalf("%d tune submits with no leaf fact", n)
		}
	})
}

// firstReady wires the store's first-ready coordinator as main does: the
// readiness monitor over a ready mock, the reference check, the tune, and
// the roll-forward with provision as this boot's provision record. The tune
// leaf's fact already holds, so the store-ready fact is what submits it.
func firstReady(t *testing.T, provision *storemigrate.LastRecord, failKind string) (storeMigrate, *fakeRollbackRunner, func(context.Context), *logkittest.Recorder, func()) {
	t.Helper()
	log, rec := logkittest.New()
	w, dataDir := tuneStore(t, storeModeOpenBao, log)
	run := newFakeRollbackRunner()
	run.failKind = failKind
	_ = w.sweeper.Sweep(t.Context(), nil) // mint every leaf: the tune leaf's reload records the fact
	r, err := storeReadinessWiring(storeModeOpenBao, false, storeModeOpenBao, secretstore.NewMock(time.Now), openJobStore(t), time.Now, notBlank, log)
	if err != nil {
		t.Fatal(err)
	}
	rb, err := storeRollbackWiring(storeRollbackDeps{mode: storeModeOpenBao, refs: noRefs{}, secrets: noExists{}, runner: run, log: log})
	if err != nil {
		t.Fatal(err)
	}
	check, err := aliasTuneWiring(w, run, rb.check, log)
	if err != nil {
		t.Fatal(err)
	}
	files, _ := storemigrate.NewStateDir(t.TempDir(), nil)
	hold, _ := storemigrate.NewHold(files, log)
	gate, err := sealrotate.NewGate(sealAt{}, func(context.Context, string) (bool, error) { return true, nil }, log)
	if err != nil {
		t.Fatal(err)
	}
	m, err := storeMigrateWiring(storeMigrateDeps{
		mode: storeModeOpenBao, hold: hold, files: files, provision: provision, inventory: migrateStubs{}, repo: migrateStubs{},
		control: &storeBackupControl{}, lock: gate, marker: migrateStubs{}, settings: migrateSettings{},
		records: migrateStubs{}, run: (&recordedRun{}).run, bootID: func() (string, error) { return migrateBoot, nil },
		monitor: r.monitor, runner: run, check: check, rerun: func() {}, log: log,
		transitKeys: migrateStubs{}, devices: migrateStubs{},
	})
	if err != nil {
		t.Fatal(err)
	}
	// renew re-mints the tune leaf, so its reload runs again.
	renew := func() {
		if err := os.RemoveAll(filepath.Join(dataDir, "tls", storeCertTuneLeafName)); err != nil {
			t.Fatal(err)
		}
		if rep := w.sweeper.Sweep(t.Context(), nil); !slices.Equal(rep.Reloaded, []string{storeCertTuneLeafName}) {
			t.Fatalf("renewal report %+v, want only the tune leaf reloaded", rep)
		}
		if _, err := r.monitor.State(t.Context()); err != nil { // a second ready reading
			t.Fatal(err)
		}
	}
	return m, run, check, rec, renew
}

// TC-1173-15: the reference check is submitted before the store-ready fact,
// once per process, and the tune once in the process; on the roll-forward
// path the store-ready fact comes only from the migration's terminal hook,
// after success and, in another process, after failure.
func TestCertTuneWiring_FirstReadyOrder(t *testing.T) {
	t.Run("no migration wanted", func(t *testing.T) {
		m, run, _, _, renew := firstReady(t, &storemigrate.LastRecord{}, "")
		m.arm(t.Context())
		<-run.done
		<-run.done
		renew()
		if got := submitted(run); !slices.Equal(got, []string{refCheckSubmit, tuneSubmit}) {
			t.Fatalf("submitted %v, want the reference check, then the tune, once each", got)
		}
	})
	for name, success := range map[string]bool{"migration succeeds": true, "migration fails": false} {
		t.Run(name, func(t *testing.T) {
			last := &storemigrate.LastRecord{}
			last.Observe(t.Context(), osoutcome.Record{Outcome: "applied", BootID: migrateBoot, RunID: fxRun,
				Reason: "r.", Author: osoutcome.AuthorAbsent})
			m, run, _, _, _ := firstReady(t, last, "")
			m.arm(t.Context())
			<-run.done
			if got := submitted(run); !slices.Equal(got, []string{migrateSubmit}) {
				t.Fatalf("submitted %v before the migration ended, want the migration alone", got)
			}
			run.workflows[storemigrate.Kind].OnTerminal(t.Context(), "j1", success, "")
			<-run.done
			<-run.done
			if got := submitted(run); !slices.Equal(got, []string{migrateSubmit, refCheckSubmit, tuneSubmit}) {
				t.Fatalf("submitted %v, want the migration, then the check, then the tune", got)
			}
		})
	}
}

// TC-1173-16: a refused tune submit is one ERROR record with err, and the
// reference check, submitted first, is unaffected. The composed check runs
// on this goroutine, so its records are written when it returns.
func TestCertTuneWiring_SubmitRefused(t *testing.T) {
	_, run, check, rec, _ := firstReady(t, &storemigrate.LastRecord{}, aliastune.Kind)
	check(t.Context())
	if got := submitted(run); !slices.Equal(got, []string{refCheckSubmit}) {
		t.Fatalf("submitted %v, want the reference check alone", got)
	}
	var refused []slog.Record
	for _, r := range rec.AtLevel(slog.LevelError) {
		if ev, _ := logkittest.Attr(r, "event"); ev == "secretstore.cert_alias_tune_submit_failed" {
			refused = append(refused, r)
		}
	}
	if len(refused) != 1 {
		t.Fatalf("%d submit-failed records, want 1:\n%s", len(refused), rec.Text())
	}
	if e, _ := logkittest.Attr(refused[0], "err"); !strings.Contains(e, "refused "+aliastune.Kind) {
		t.Errorf("err = %q, want the runner's refusal", e)
	}
}

// A submit before the runner is handed over refuses, so a fact recorded that
// early can never submit through a nil runner.
func TestCertTune_SubmitBeforeRunner(t *testing.T) {
	ct, err := newCertTune(slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if err := ct.submit(t.Context()); err == nil {
		t.Error("a submit with no runner was accepted")
	}
	if _, err := newCertTune(nil); err == nil {
		t.Error("a nil logger was accepted")
	}
}
