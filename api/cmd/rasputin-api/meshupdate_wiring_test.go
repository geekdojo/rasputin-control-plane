package main

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh"
	"github.com/geekdojo/rasputin-control-plane/api/internal/osoutcome"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca/tlscatest"
	"github.com/geekdojo/rasputin-control-plane/api/internal/updater"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// The private network coordinator's part of an OS update
// (geekdojo/geekdojo-brain#1037).

// passGate is a mesh.DataGate that lets every start go ahead.
type passGate struct{}

func (passGate) BeforeStart(context.Context, string) error { return nil }

// testMeshDocker is a Docker supervisor's gate and logger for wiring tests
// that do not start a container.
func testMeshDocker(t *testing.T) meshDockerDeps {
	t.Helper()
	log, _ := logkittest.New()
	return meshDockerDeps{gate: passGate{}, log: log}
}

// startedNever is a mesh start fact that never changes.
type startedNever struct{}

func (startedNever) StartState() (bool, string, <-chan struct{}) {
	return false, "", make(chan struct{})
}

// TC-1037-15: in self-hosted Docker mode the wiring builds the copier and
// the check, and the supervisor holds the gate; under mock, external and
// unavailable mesh it builds nothing, so copy_mesh skips; the supervisor
// refuses a nil gate or logger.
func TestMeshUpdateWiring_TC1037_15(t *testing.T) {
	t.Setenv("RASPUTIN_HEADSCALE_URL", "https://127.0.0.1:18080")
	t.Setenv("RASPUTIN_HEADSCALE_SUPERVISOR", "noop")
	cp := tlscatest.Controlplane(t, t.TempDir())
	log, _ := logkittest.New()
	for name, wire := range map[string]func() (meshWiring, error){
		"self-hosted": func() (meshWiring, error) {
			return wireSelfHostedMesh(t.TempDir(), cp, "dev@example.com", testMeshDocker(t))
		},
		"external": func() (meshWiring, error) {
			return wireExternalMesh(t.TempDir(), cp, "dev@example.com", "https://hs.example", "hskey-test", testMeshDocker(t))
		},
		"mock":        func() (meshWiring, error) { return wireMockMesh(t.TempDir(), "dev@example.com") },
		"unavailable": func() (meshWiring, error) { return wireUnavailableMesh("dev@example.com", "test") },
	} {
		t.Run(name, func(t *testing.T) {
			mw, err := wire()
			if err != nil {
				t.Fatal(err)
			}
			if (mw.docker != nil) != (name == "self-hosted") {
				t.Fatalf("docker supervisor set = %v", mw.docker != nil)
			}
			u, err := meshUpdateWiring(meshUpdateDeps{docker: mw.docker, started: startedNever{}, dataDir: t.TempDir(),
				meshStateDir: t.TempDir(), log: log})
			if err != nil {
				t.Fatal(err)
			}
			if name != "self-hosted" {
				if u.copier != nil || u.check != nil {
					t.Errorf("built %v %v outside self-hosted mode", u.copier, u.check)
				}
				return
			}
			if u.copier == nil || u.check == nil {
				t.Fatalf("self-hosted built copier %v check %v", u.copier, u.check)
			}
			if _, ok := u.copier.(updater.CopyRetirer); !ok {
				t.Error("the copier cannot retire its copy")
			}
		})
	}
	t.Run("self-hosted with no start fact refuses", func(t *testing.T) {
		mw, err := wireSelfHostedMesh(t.TempDir(), cp, "dev@example.com", testMeshDocker(t))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := meshUpdateWiring(meshUpdateDeps{docker: mw.docker, dataDir: t.TempDir(), meshStateDir: t.TempDir(), log: log}); err == nil {
			t.Error("a nil start fact was accepted")
		}
	})
	t.Run("the supervisor refuses a nil gate or logger", func(t *testing.T) {
		for _, md := range []meshDockerDeps{{log: log}, {gate: passGate{}}} {
			if _, err := newDockerSupervisor(t.TempDir(), cp, md); err == nil {
				t.Errorf("%+v accepted", md)
			}
		}
		if _, err := newDockerSupervisor(t.TempDir(), cp, testMeshDocker(t)); err != nil {
			t.Errorf("a gate and a logger were refused: %v", err)
		}
	})
}

// TC-1037-13: the commit checks are the store's, the private network's,
// then the identity service's.
func TestCommitChecks_TC1037_13_Order(t *testing.T) {
	log, _ := logkittest.New()
	store, err := updater.NewSelfStoreCheck(secretstore.Disabled{}, retireNothing{}, log)
	if err != nil {
		t.Fatal(err)
	}
	meshCheck, err := updater.NewSelfMeshCheck(startedNever{}, retireNothing{}, log)
	if err != nil {
		t.Fatal(err)
	}
	w, err := identityUpdateFor(t, identityModeKeycloak, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if got, want := commitChecks(store, meshCheck, w.check, nil), []updater.CommitCheck{store, meshCheck, w.check}; !reflect.DeepEqual(got, want) {
		t.Errorf("commitChecks = %v, want store, mesh, identity", got)
	}
	if got := commitChecks(nil, meshCheck, nil, nil); !reflect.DeepEqual(got, []updater.CommitCheck{meshCheck}) {
		t.Errorf("mesh only = %v", got)
	}
}

// TC-1037-08: the mesh.version_check source is declared at the gate's
// record, current as OK and the other three as Alert, with the plan's
// title.
func TestOutcomeSources_TC1037_08_MeshVersionCheck(t *testing.T) {
	var got *osoutcome.Source
	srcs := outcomeSources(outcomeRunDir, noObservers)
	for i := range srcs {
		if srcs[i].Kind == "mesh.version_check" {
			got = &srcs[i]
		}
	}
	if got == nil {
		t.Fatal("no mesh.version_check source")
	}
	if got.Path != "/run/rasputin-mesh-version/outcome" || got.KeyField != osoutcome.FieldBootID ||
		!slices.Equal(got.Fields, []string{osoutcome.FieldBootID, osoutcome.FieldReason}) {
		t.Errorf("source %+v", got)
	}
	want := map[string]osoutcome.Verdict{"current": osoutcome.OK, "restored": osoutcome.Alert, "refused": osoutcome.Alert, "failed": osoutcome.Alert}
	if !reflect.DeepEqual(got.Outcomes, want) {
		t.Errorf("Outcomes = %v, want %v", got.Outcomes, want)
	}
	if got.Title != "The private network's data was rolled back, or the private network was held stopped" {
		t.Errorf("Title = %q", got.Title)
	}
}

// TC-1037-08: the real gate, writing its record under a temporary run dir,
// tells a real outcome reader over a temporary ledger: a refusal is one
// failed job and a crit alert carrying the gate's sentence; a later current
// in the same boot is a succeeded job and clears the alert.
func TestFunctional_TC1037_08_MeshVersionOutcome(t *testing.T) {
	e := newOutcomeEnv(t)
	r := e.reader(t, (&outcomeRun{}).run)
	svc := e.alertsService(t, r)
	root := t.TempDir()
	meshState := filepath.Join(root, "mesh")
	log, rec := logkittest.New()
	g, err := meshDataGateWiring(root, meshState, e.runDir, e.bootIDPath, r, log)
	if err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(headscaleStateDir(meshState), "data")
	if err := os.MkdirAll(data, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(data, "db.sqlite"), []byte("db"), 0o600); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(headscaleStateDir(meshState), meshVersionMarker)
	if err := os.WriteFile(marker, []byte("0.30.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err = g.BeforeStart(t.Context(), "0.29.7")
	if _, ok := err.(*mesh.StartRefused); !ok {
		t.Fatalf("BeforeStart = %v, want a *mesh.StartRefused", err)
	}
	js, err := e.ledger.ListAllJobsByKind(t.Context(), meshVersionKind)
	if err != nil {
		t.Fatal(err)
	}
	if len(js) != 1 || js[0].Status != jobs.StatusFailed || !strings.HasPrefix(js[0].Error, "The private network's data was last used by a newer coordinator version (0.30.0)") {
		t.Fatalf("jobs %+v; log %s", js, rec.Text())
	}
	all, err := svc.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range all {
		if a.ID == osoutcome.AlertIDPrefix+meshVersionKind {
			found = a.Severity == proto.AlertCrit && a.Detail == js[0].Error
		}
	}
	if !found {
		t.Errorf("no crit %s alert carrying the sentence: %v", meshVersionKind, jobAlertIDs(t, svc))
	}
	if err := os.WriteFile(marker, []byte("0.29.7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := g.BeforeStart(t.Context(), "0.29.7"); err != nil {
		t.Fatal(err)
	}
	if n := e.count(t, meshVersionKind); n != 2 {
		t.Errorf("%d jobs after a current, want 2", n)
	}
	if got := jobAlertIDs(t, svc); len(got) != 0 {
		t.Errorf("alerts after a current: %v", got)
	}
}
