package apps

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/nats-io/nats.go"
)

// geekdojo/geekdojo-brain#1228, fix thread: the delete saga removes the relay
// socket of an app the runner pool holds, inside teardown_leaf, and of no
// other app unless a tile is listed (relayToRemove).

// The delete saga's steps, for every identity (TC-1228-45, TC-1081-07).
var fiveDeleteSteps = []string{"stop", "teardown_leaf", "teardown_sso_client", "remove", "destroy_secrets"}

const poolTile = "pool-tile"

// seedTileApp is seedOnlineApp for an app of tile (a custom app when "").
func seedTileApp(t *testing.T, nodeID, appID, tile string) (*Store, *inventory.Store) {
	t.Helper()
	store := newStore(t)
	inv := newInventory(t)
	now := time.Now().UTC()
	if err := inv.Insert(context.Background(), &proto.Node{ID: nodeID, Role: proto.RoleCompute, Hostname: nodeID + ".test", FirstSeen: now, LastSeen: now}); err != nil {
		t.Fatal(err)
	}
	a := makeApp(appID, "app")
	a.TargetNode, a.SourceTile = nodeID, tile
	if tile != "" {
		a.ComposeCatalogVersion = 5
	}
	if err := store.Create(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	return store, inv
}

// heldSpy is a held predicate with a fixed answer that counts its calls.
type heldSpy struct {
	answer func(*App) bool
	n      atomic.Int32
}

func (h *heldSpy) held(a *App) bool { h.n.Add(1); return h.answer(a) }

func heldBy(answer bool) *heldSpy { return &heldSpy{answer: func(*App) bool { return answer }} }

func noRetry(context.Context, string) {}

// leafCounter answers app.leaf on nodeID and counts the requests.
func leafCounter(t *testing.T, nc *nats.Conn, nodeID string) *atomic.Int32 {
	t.Helper()
	var n atomic.Int32
	sub, err := nc.Subscribe(proto.AppLeafSubject(nodeID), func(m *nats.Msg) {
		n.Add(1)
		_ = m.Respond([]byte(`{"ok":true}`))
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sub.Unsubscribe() })
	return &n
}

func linesWith(logs []string, s string) []string {
	var out []string
	for _, l := range logs {
		if strings.Contains(l, s) {
			out = append(out, l)
		}
	}
	return out
}

// runDelete runs the delete saga over identity against store and inv on an
// agent that answers docker.stop.
func runDelete(t *testing.T, nc *nats.Conn, store *Store, inv *inventory.Store, removeLeaf LeafRemover, identity AppIdentity, appID string) workflowRun {
	t.Helper()
	w := wf(t)(DeleteWorkflow(store, inv, nc, removeLeaf, testSecretDeps(), identity, ssoFor(store)))
	return runWorkflow(t, w, nc, `{"appId":"`+appID+`"}`, "job-del")
}

// TC-1228-45: a held app's delete revokes its relay once, granted or not; an
// app that is not held, and a custom app, get nothing, and the custom app's
// tile-less row is never shown to the held predicate. The steps are the five
// in every case.
func TestDelete_TC1228_45_HeldAppIsRevoked(t *testing.T) {
	for _, tc := range []struct {
		name         string
		tile         string
		granted      bool
		held         bool
		wantRevokes  int
		wantHeldCall bool
	}{
		{name: "(a) held, grant lost to an edit", tile: poolTile, held: true, wantRevokes: 1, wantHeldCall: true},
		{name: "(b) held and granted", tile: poolTile, granted: true, held: true, wantRevokes: 1, wantHeldCall: true},
		{name: "(c) an ordinary tile, not held", tile: "immich", wantHeldCall: true},
		{name: "(d) a custom app", tile: "", held: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nc := startNATS(t)
			store, inv := seedTileApp(t, "n", delAppID, tc.tile)
			fakeDeleteAgent(t, nc, "n")
			leaves := leafCounter(t, nc, "n")
			issuer := &fakeIssuer{}
			held := heldBy(tc.held)
			identity := withGrant(t, AppIdentity{issuer: issuer}, func(*App) bool { return tc.granted }, held.held, noRetry)
			if got := deleteSteps(t, identity); !slices.Equal(got, fiveDeleteSteps) {
				t.Errorf("TC-1228-45 steps %v, want %v", got, fiveDeleteSteps)
			}
			run := runDelete(t, nc, store, inv, nil, identity, delAppID)
			if run.err != nil {
				t.Fatalf("TC-1228-45 failed at %s: %v", run.failedAt, run.err)
			}
			if _, ok := run.results["remove"]; !ok {
				t.Error("TC-1228-45 the saga did not reach remove")
			}
			if leaves.Load() != 1 {
				t.Errorf("TC-1228-45 %d leaf teardown requests, want 1", leaves.Load())
			}
			got := issuer.revokes()
			if len(got) != tc.wantRevokes || (tc.wantRevokes == 1 && got[0] != delAppID+"@n") {
				t.Errorf("TC-1228-45 revoked %v, want %d for %s@n", got, tc.wantRevokes, delAppID)
			}
			if tc.wantRevokes == 0 {
				if l := linesWith(run.logs, "relay"); len(l) != 0 {
					t.Errorf("TC-1228-45 log lines mention relay: %v", l)
				}
			}
			if called := held.n.Load() > 0; called != tc.wantHeldCall {
				t.Errorf("TC-1228-45 held predicate called %d times, want called=%v", held.n.Load(), tc.wantHeldCall)
			}
		})
	}
}

// TC-1228-46: a revoke with no responder, or one the node refuses, is one
// WARN naming the app and the node; the delete still removes the row and
// destroys its secrets.
func TestDelete_TC1228_46_FailedRevokeNeverFailsTheDelete(t *testing.T) {
	for name, revokeErr := range map[string]error{
		"no responder": nats.ErrNoResponders,
		"refused":      errors.New("node n refused to remove the relay socket"),
	} {
		t.Run(name, func(t *testing.T) {
			nc := startNATS(t)
			store, inv := seedTileApp(t, "n", delAppID, poolTile)
			fakeDeleteAgent(t, nc, "n")
			issuer := &fakeIssuer{revokeErr: revokeErr}
			identity := withGrant(t, AppIdentity{issuer: issuer}, func(*App) bool { return false }, heldBy(true).held, noRetry)
			run := runDelete(t, nc, store, inv, nil, identity, delAppID)
			if run.err != nil {
				t.Fatalf("TC-1228-46 failed at %s: %v", run.failedAt, run.err)
			}
			lines := linesWith(run.logs, "relay teardown of")
			if len(lines) != 1 || !strings.HasPrefix(lines[0], "warn: relay teardown of "+delAppID+" on n failed: ") {
				t.Errorf("TC-1228-46 relay teardown lines %v, want one WARN naming %s on n", lines, delAppID)
			}
			for _, step := range []string{"remove", "destroy_secrets"} {
				if _, ok := run.results[step]; !ok {
					t.Errorf("TC-1228-46 the saga did not run %s", step)
				}
			}
			if row, err := store.Get(context.Background(), delAppID); err != nil || row != nil {
				t.Errorf("TC-1228-46 the row is still there: %+v, %v", row, err)
			}
		})
	}
}

// TC-1228-47: with the node gone from inventory, a held app gets one skip
// WARN and no revoke, and its control-plane leaf directory is still removed;
// an app that is not held gets no relay line.
func TestDelete_TC1228_47_NodeGone(t *testing.T) {
	for _, held := range []bool{true, false} {
		t.Run(map[bool]string{true: "held", false: "not held"}[held], func(t *testing.T) {
			nc := startNATS(t)
			store, inv := seedTileApp(t, "n", delAppID, poolTile)
			if err := inv.Delete(context.Background(), "n"); err != nil {
				t.Fatal(err)
			}
			var removed []string
			rm := func(id string) error { removed = append(removed, id); return nil }
			issuer := &fakeIssuer{}
			identity := withGrant(t, AppIdentity{issuer: issuer}, func(*App) bool { return false }, heldBy(held).held, noRetry)
			run := runDelete(t, nc, store, inv, rm, identity, delAppID)
			if run.err != nil {
				t.Fatalf("TC-1228-47 failed at %s: %v", run.failedAt, run.err)
			}
			if got := issuer.revokes(); len(got) != 0 {
				t.Errorf("TC-1228-47 revoked %v on a node that is gone", got)
			}
			if !slices.Equal(removed, []string{delAppID}) {
				t.Errorf("TC-1228-47 removeLeaf got %v, want [%s]", removed, delAppID)
			}
			skips := linesWith(run.logs, "skip relay teardown")
			if held && (len(skips) != 1 || !strings.HasPrefix(skips[0], "warn: ")) {
				t.Errorf("TC-1228-47 skip lines %v, want one WARN", skips)
			}
			if !held {
				if l := linesWith(run.logs, "relay teardown"); len(l) != 0 {
					t.Errorf("TC-1228-47 an app that is not held logged %v", l)
				}
			}
		})
	}
}

// TC-1228-48: with a listed tile and the runner-pool grant together, each
// deleted app is revoked exactly once: a held app, an app of the listed tile
// and a custom app.
func TestDelete_TC1228_48_ListedTileAndGrantRevokeOnce(t *testing.T) {
	for name, tile := range map[string]string{"held app": poolTile, "listed tile": "uptime-kuma", "custom app": ""} {
		t.Run(name, func(t *testing.T) {
			nc := startNATS(t)
			store, inv := seedTileApp(t, "n", delAppID, tile)
			fakeDeleteAgent(t, nc, "n")
			issuer := &fakeIssuer{}
			identity := withGrant(t, grant(issuer, "uptime-kuma"), func(*App) bool { return false },
				func(a *App) bool { return a.SourceTile == poolTile }, noRetry)
			if run := runDelete(t, nc, store, inv, nil, identity, delAppID); run.err != nil {
				t.Fatalf("TC-1228-48 failed at %s: %v", run.failedAt, run.err)
			}
			if got := issuer.revokes(); !slices.Equal(got, []string{delAppID + "@n"}) {
				t.Errorf("TC-1228-48 revoked %v, want exactly [%s@n]", got, delAppID)
			}
		})
	}
}

// TC-1228-49: WithGrant refuses each missing part by name, and held never
// widens the grant: an app that is held but not granted is pushed exactly
// the golden bytes, with no Relay and no Issue.
func TestAppIdentity_TC1228_49_WithGrantContract(t *testing.T) {
	yes := func(*App) bool { return true }
	for name, c := range map[string]struct {
		a              AppIdentity
		granted, held  func(*App) bool
		retry          func(context.Context, string)
		wantInTheError string
	}{
		"nil granted": {AppIdentity{issuer: &fakeIssuer{}}, nil, yes, noRetry, "grant predicate"},
		"nil held":    {AppIdentity{issuer: &fakeIssuer{}}, yes, nil, noRetry, "held predicate"},
		"nil retry":   {AppIdentity{issuer: &fakeIssuer{}}, yes, yes, nil, "pending retry"},
		"no issuer":   {AppIdentity{}, yes, yes, noRetry, "no issuer"},
	} {
		if _, err := c.a.WithGrant(c.granted, c.held, c.retry); err == nil || !strings.Contains(err.Error(), c.wantInTheError) {
			t.Errorf("TC-1228-49 WithGrant with %s = %v, want an error naming %q", name, err, c.wantInTheError)
		}
	}

	issuer := &fakeIssuer{}
	identity := withGrant(t, AppIdentity{issuer: issuer}, func(*App) bool { return false }, yes, noRetry)
	if identity.Any() {
		t.Error("TC-1228-49 Any() is true with no tile listed")
	}
	if identity.Granted(&App{ID: testAppID, SourceTile: "minecraft", ComposeCatalogVersion: 1}) {
		t.Error("TC-1228-49 a held app that is not granted is Granted")
	}
	build := func(store *Store, inv *inventory.Store, nc *nats.Conn, secrets SecretSource) (jobs.Workflow, error) {
		return DeployWorkflow(store, inv, nc, nil, secrets, identity, testPlatform(t), ssoFor(store))
	}
	for _, c := range deployGoldenCases() {
		if c.name != "plain-tile" {
			continue
		}
		got, data := deployGoldenWire(t, build, c)
		want, err := os.ReadFile(filepath.Join(deployGoldenDir, c.name+".golden"))
		if err != nil {
			t.Fatal(err)
		}
		if got != string(want) {
			t.Errorf("TC-1228-49 a held app's push differs from the golden: %s", data)
		}
	}
	if n := issuer.calls(); n != 0 {
		t.Errorf("TC-1228-49 Issue called %d times for a held app that is not granted", n)
	}
}

// relayAgentLog is a fake issuer whose revokes stand for the relay removes a
// node receives, for TC-1228-55.
type relayAgentLog struct {
	mu      sync.Mutex
	removes []string
}

func (r *relayAgentLog) Issue(context.Context, *App) error { return nil }
func (r *relayAgentLog) Revoke(_ context.Context, a *App) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.removes = append(r.removes, a.ID+"@"+a.TargetNode)
	return nil
}

// TC-1228-55: a delete the old binary started (its stop and teardown_leaf
// ran, no relay remove was sent) and Recover failed completes when it is
// submitted again under the new wiring: exactly one relay remove, the row
// removed, destroy_secrets run.
func TestDelete_TC1228_55_RetriedAfterAnUpgrade(t *testing.T) {
	nc := startNATS(t)
	store, inv := seedTileApp(t, "n", delAppID, poolTile)
	agent := fakeDeleteAgent(t, nc, "n")
	relay := &relayAgentLog{}

	// The old binary: no held predicate, so its teardown_leaf sends no remove.
	old := wf(t)(DeleteWorkflow(store, inv, nc, nil, testSecretDeps(), AppIdentity{issuer: relay}, ssoFor(store)))
	for _, s := range old.Steps[:2] {
		sc := newStepCtxNATS(`{"appId":"`+delAppID+`"}`, nc)
		if _, err := s.Do(sc); err != nil {
			t.Fatalf("the old %s: %v", s.Name, err)
		}
	}
	if len(relay.removes) != 0 {
		t.Fatalf("the old binary sent %v", relay.removes)
	}
	// Recover fails the job here (TestRunner_Recover_FailsInflightJobs); a
	// fresh app.delete runs the new workflow from the top.
	identity := withGrant(t, AppIdentity{issuer: relay}, func(*App) bool { return false }, heldBy(true).held, noRetry)
	run := runDelete(t, nc, store, inv, nil, identity, delAppID)
	if run.err != nil {
		t.Fatalf("TC-1228-55 the retried delete failed at %s: %v", run.failedAt, run.err)
	}
	if len(agent.stops()) != 2 {
		t.Errorf("TC-1228-55 %d stops, want the old one and the retried one", len(agent.stops()))
	}
	if !slices.Equal(relay.removes, []string{delAppID + "@n"}) {
		t.Errorf("TC-1228-55 relay removes %v, want exactly one for %s@n", relay.removes, delAppID)
	}
	if _, ok := run.results["destroy_secrets"]; !ok {
		t.Error("TC-1228-55 destroy_secrets did not run")
	}
	if row, err := store.Get(context.Background(), delAppID); err != nil || row != nil {
		t.Errorf("TC-1228-55 the row is still there: %+v, %v", row, err)
	}
}
