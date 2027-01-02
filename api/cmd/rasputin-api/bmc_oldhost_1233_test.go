package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	natsserver "github.com/nats-io/nats-server/v2/test"
	"github.com/nats-io/nats.go"
	"github.com/oklog/ulid/v2"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/bmc"
	"github.com/geekdojo/rasputin-control-plane/api/internal/catalogsync"
	"github.com/geekdojo/rasputin-control-plane/api/internal/credmac/credmactest"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerpools"
	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerstart"
	"github.com/geekdojo/rasputin-control-plane/api/internal/setup"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

// readyAll is a worker path ready on every board, whatever its preloads.
type readyAll struct{}

func (readyAll) Ready(_ context.Context, _ proto.RunnerWorkerImage, nodes []string) (map[string]bool, error) {
	out := map[string]bool{}
	for _, n := range nodes {
		out[n] = true
	}
	return out, nil
}

func (readyAll) Forget(string) {}

func (readyAll) Fail(context.Context, string, string, string) {}

// noStart starts no runner: this test reserves nothing.
type noStart struct{}

func (noStart) Admit(context.Context, string, proto.RunnerWorkerAdmitCmd) (proto.RunnerWorkerAdmitAck, error) {
	return proto.RunnerWorkerAdmitAck{}, errors.New("not in this test")
}

func (noStart) Start(context.Context, runnerstart.Request) (runnerstart.Result, error) {
	return runnerstart.Result{}, errors.New("not in this test")
}

// TestF1233_BMCCoord_FormerHostMemberGetsNoJobs (cases 1 and 7,
// geekdojo/geekdojo-brain#1233, F-1233-73): an old BMC host that is already
// one of a pool's boards is barred for good after the host moves, and is sent
// nothing, through the production wiring: newRunnerPoolService's holds
// passed to bmc.ConfigureWorkflow as main passes runnerPoolHolds, and
// bmcHostSetting over a real setup store as every rule's BMC reader. The
// pool service's Candidates shows it excluded with the former-host sentence,
// SetMembers refuses it, the coordinator rule refuses it, and the same
// service with a worker path ready on every board (production's only
// difference) leaves it out of job eligibility while the pool's other board
// stays eligible.
func TestF1233_BMCCoord_FormerHostMemberGetsNoJobs(t *testing.T) {
	const oldHost, newHost, board, coord = "old-host", "new-host", "board-n", "coord"
	ctx := t.Context()
	log := slog.New(slog.DiscardHandler)
	srv := natsserver.RunRandClientPortServer()
	t.Cleanup(srv.Shutdown)
	nc, err := nats.Connect(srv.ClientURL())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	db := filepath.Join(t.TempDir(), "rasputin.db")
	js, err := jobs.OpenStore(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = js.Close() })
	runner := jobs.NewRunner(js, nc)
	inv, err := openInventory(ctx, db, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	setupStore, err := setup.OpenStore(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = setupStore.Close() })
	store, _, grant := wiredRunnerPoolStores(t)
	appsStore := openAppsStore(t)
	rp, err := newRunnerPoolService(ctx, runnerPoolDeps{DBPath: db, Store: store, Grant: grant, Apps: appsStore, Inventory: inv,
		Tokens: noTokens{}, Bus: nc, Runner: runner, Jobs: js, Setup: setupStore, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rp.Attempts.Close() })
	bmcStore, err := bmc.OpenStore(ctx, filepath.Join(t.TempDir(), "bmc.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bmcStore.Close() })
	bmcSvc, err := bmc.NewService(bmc.Config{HostNodeID: oldHost, MAC: credmactest.Key(t)}, bmcStore, nc)
	if err != nil {
		t.Fatal(err)
	}
	runner.Register(bmc.ConfigureWorkflow(bmcSvc, inv, setupStore, bmc.NewSessionManager(bmcSvc), nil, rp.Holds, log))

	now := time.Now().UTC()
	for _, id := range []string{oldHost, newHost, board, coord} {
		if err := inv.Insert(ctx, &proto.Node{ID: id, Role: proto.RoleCompute, Architecture: "arm64", Hostname: id + ".test",
			FirstSeen: now, LastSeen: now, ImageVersion: "2026.12.0", ImageVersionConfirmedAt: &now,
			Capabilities: []string{proto.CapabilityRunnerWorker}}); err != nil {
			t.Fatal(err)
		}
	}
	const compose = "services:\n  coordinator:\n    image: c\n"
	worker := tileschema.ImageBinding{Image: "ghcr.io/geekdojo/w:1@sha256:" + fmt.Sprintf("%064d", 1),
		Platforms: []tileschema.PlatformDigest{{Arch: "arm64", Digest: "sha256:" + fmt.Sprintf("%064d", 2)}}}
	if err := store.RecordRunnerPoolVersions(ctx, []catalogsync.RunnerPoolVersion{{TileID: "pool-t", Compose: compose, CatalogVersion: 1,
		RunnerPool: tileschema.RunnerPool{Worker: worker}}}); err != nil {
		t.Fatal(err)
	}
	app := &apps.App{ID: ulid.Make().String(), Name: "runners", ComposeYAML: compose, TargetNode: coord, SourceTile: "pool-t",
		ComposeCatalogVersion: 1, LastStatus: proto.AppStatusStopped, CreatedAt: now, UpdatedAt: now}
	if err := appsStore.Create(ctx, app); err != nil {
		t.Fatal(err)
	}
	// The old host is already one of the pool's boards, and the BMC host.
	if _, err := store.SetMembers(ctx, app.ID, ulid.Make().String(), "arm64", []string{oldHost, board}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SetMaxRunning(ctx, app.ID, 4, now); err != nil {
		t.Fatal(err)
	}
	if err := setupStore.Set(ctx, setup.KeyBMCHostNode, oldHost); err != nil {
		t.Fatal(err)
	}
	// Both hosts' agents are online and ack; each counts what it is sent.
	var sentMu sync.Mutex
	sent := map[string]int{}
	for _, h := range []string{oldHost, newHost} {
		sub, err := nc.Subscribe(proto.BMCConfigureSubject(h), func(m *nats.Msg) {
			var cmd proto.BMCConfigureCmd
			_ = json.Unmarshal(m.Data, &cmd)
			sentMu.Lock()
			sent[h]++
			sentMu.Unlock()
			ack, _ := json.Marshal(proto.BMCConfigureAck{OK: true, ConfigHash: cmd.ConfigHash})
			_ = m.Respond(ack)
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = sub.Unsubscribe() })
	}
	if err := nc.Flush(); err != nil {
		t.Fatal(err)
	}
	j, err := runner.Submit(ctx, "bmc.configure", bmc.ConfigureSpec{Kind: "mock", HostNodeID: newHost,
		Config: json.RawMessage(`{"targets":["` + board + `"]}`), ConfigHash: "h"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	runner.Wait()
	if done, _ := js.GetJob(ctx, j.ID); done.Status != jobs.StatusSucceeded {
		t.Fatalf("the move: %s %q", done.Status, done.Error)
	}
	if l, err := (bmcHostSetting{store: setupStore}).FormerHosts(ctx); err != nil || !slices.Equal(l, []string{oldHost}) {
		t.Fatalf("bmcHostSetting.FormerHosts = %q, %v; want [%s]", l, err, oldHost)
	}
	sentMu.Lock()
	if sent[oldHost] != 0 || sent[newHost] != 1 {
		t.Errorf("the move sent the old host %d and the new host %d messages; want 0 and 1", sent[oldHost], sent[newHost])
	}
	sentMu.Unlock()

	sentence := "Node " + oldHost + " has been the cluster's BMC host or runs a BMC, so runner-pool work cannot run on it."
	view, err := rp.Service.Candidates(ctx, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range view.Candidates {
		if c.NodeID == oldHost && c.Excluded != sentence {
			t.Errorf("production candidates: the old host %q, want %q", c.Excluded, sentence)
		}
	}
	if got, err := rp.Holds.CoordinatorRefusal(ctx, oldHost); err != nil || got != sentence {
		t.Errorf("production coordinator rule on the old host: %q %v, want %q", got, err, sentence)
	}
	var refusal *runnerpools.OwnerRefusal
	if _, err := rp.Service.SetMembers(ctx, app.ID, "arm64", []string{oldHost, board}); !errors.As(err, &refusal) || err.Error() != sentence {
		t.Errorf("production SetMembers with the old host: %v, want %q", err, sentence)
	}

	ledger, err := runnerpools.NewLedger(runnerpools.LedgerDeps{Store: store, Held: rp.Holds, NewID: func() string { return ulid.Make().String() },
		Now: time.Now, Hold: ledgerHold, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := runnerpools.New(runnerpools.Deps{Store: store, Apps: appsStore, Nodes: inv, BMC: bmcHostSetting{store: setupStore},
		Workers: readyAll{}, Grant: grant, Jobs: runner, JobStatus: js, Ledger: ledger, Cleanup: rp.Cleanup, Starter: noStart{},
		NewID: func() string { return ulid.Make().String() }, Now: time.Now, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	p, _, err := store.Pool(ctx, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	set, err := store.Snapshot(ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if set.Binding, err = grant.Check(ctx, app); err != nil {
		t.Fatal(err)
	}
	n, excl, err := svc.Eligible(ctx, set)
	if err != nil {
		t.Fatal(err)
	}
	reasons := map[string]string{}
	for _, e := range excl {
		reasons[e.NodeID] = e.Reason
	}
	if n != 1 || reasons[oldHost] != sentence || reasons[board] != "" {
		t.Errorf("eligible %d, reasons %q; want 1 with the old host excluded by %q", n, reasons, sentence)
	}
}
