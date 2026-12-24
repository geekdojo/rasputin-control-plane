package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore"
	"github.com/geekdojo/rasputin-control-plane/api/internal/updater"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// identityUpdateFor wires the identity update for mode over a real monitor,
// as main does.
func identityUpdateFor(t *testing.T, mode, dataDir string) (identityUpdate, error) {
	t.Helper()
	st, err := identityStateWiring(identityDeps(t, identityModeKeycloak, &identityCounts{}))
	if err != nil {
		t.Fatal(err)
	}
	log, _ := logkittest.New()
	return identityUpdateWiring(identityUpdateDeps{
		mode: mode, monitor: st.monitor, health: readyNever{}, run: execNever,
		fsys: os.DirFS(t.TempDir()), ledger: openLedgerAt(t, filepath.Join(t.TempDir(), "jobs.db")),
		movePending: (&moveStateHolder{}).Pending, dataDir: dataDir, apiStart: time.Now(), now: time.Now, log: log,
	})
}

// readyNever answers /health/ready as not ready; retireNothing retires
// nothing. Neither is reached by these tests' assertions.
type readyNever struct{}

func (readyNever) Ready(context.Context) error { return errors.New("not ready") }

type retireNothing struct{}

func (retireNothing) RetireCopy(context.Context, string) error { return nil }

func execNever(context.Context, string, ...string) ([]byte, error) {
	return nil, errors.New("not run in this test")
}

// TC-1008-24 (wiring half): under keycloak the identity copier and check
// exist, the copy is <dataDir>/identity-preupdate.tar (the check's commit
// retires exactly that file), and PostgreSQL's data directory is
// <dataDir>/identity-db/data. Under off and mock there is neither.
// TC-1009-25 extends it to the set-aside copy.
func TestIdentityUpdateWiring(t *testing.T) {
	dataDir := t.TempDir()
	w, err := identityUpdateFor(t, identityModeKeycloak, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if w.copier == nil || w.check == nil {
		t.Fatalf("under keycloak: %+v, want a copier and a check", w)
	}
	if identityDBDataDir != "identity-db/data" {
		t.Errorf("identityDBDataDir = %q, want keycloak-db.service's identity-db/data", identityDBDataDir)
	}
	// TC-1009-25: the identity commit check's retirer is the copier, whose
	// set-aside copy is <dataDir>/identity-rolled-back.tar, so the commit
	// retires both files.
	copyPath := filepath.Join(dataDir, "identity-preupdate.tar")
	asidePath := filepath.Join(dataDir, "identity-rolled-back.tar")
	for _, p := range []string{copyPath, asidePath} {
		if err := os.WriteFile(p, []byte("copy"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	w.check.Committed(t.Context(), "j1")
	for _, p := range []string{copyPath, asidePath} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("after the commit %s: %v, want it retired", p, err)
		}
	}

	// TC-1009-25: under any other backend no identity copier is built, so
	// nothing retires the set-aside copy.
	for _, mode := range []string{"", identityModeMock} {
		w, err := identityUpdateFor(t, mode, dataDir)
		if err != nil || w.copier != nil || w.check != nil {
			t.Errorf("mode %q: (%+v, %v), want nothing", mode, w, err)
		}
	}

	log, _ := logkittest.New()
	if _, err := identityUpdateWiring(identityUpdateDeps{mode: identityModeKeycloak, log: log}); err == nil {
		t.Error("nil collaborators under keycloak were accepted")
	}
}

// TC-1008-24 (with TC-1287-37): the commit checks are the store's, the
// mesh's, then the identity service's, then the accounts start sweep's
// last, with no typed nil when any is absent.
func TestCommitChecks(t *testing.T) {
	log, _ := logkittest.New()
	store, err := updater.NewSelfStoreCheck(secretstore.Disabled{}, retireNothing{}, log)
	if err != nil {
		t.Fatal(err)
	}
	w, err := identityUpdateFor(t, identityModeKeycloak, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sweep := sweepCheckFor(t)
	for name, tc := range map[string]struct {
		got, want []updater.CommitCheck
	}{
		"both":          {commitChecks(store, nil, w.check, nil), []updater.CommitCheck{store, w.check}},
		"store only":    {commitChecks(store, nil, nil, nil), []updater.CommitCheck{store}},
		"identity only": {commitChecks(nil, nil, w.check, nil), []updater.CommitCheck{w.check}},
		"neither":       {commitChecks(nil, nil, nil, nil), nil},
		"sweep last":    {commitChecks(store, nil, w.check, sweep), []updater.CommitCheck{store, w.check, sweep}},
		"sweep only":    {commitChecks(nil, nil, nil, sweep), []updater.CommitCheck{sweep}},
	} {
		if !reflect.DeepEqual(tc.got, tc.want) {
			t.Errorf("%s: %v, want %v", name, tc.got, tc.want)
		}
		for _, c := range tc.got {
			if reflect.ValueOf(c).IsNil() {
				t.Errorf("%s: a typed nil in the list", name)
			}
		}
	}
}

// moveStateHolder.Pending is errMoveUnwired until the move is wired, which
// the identity check reads as a wait.
func TestMoveStateHolder_PendingUnwired(t *testing.T) {
	if _, err := (&moveStateHolder{}).Pending(t.Context()); !errors.Is(err, errMoveUnwired) {
		t.Fatalf("Pending = %v, want errMoveUnwired", err)
	}
}
