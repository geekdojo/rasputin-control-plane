package api

// The BMC host and a runner pool's coordinator are kept apart in both
// directions, through the real routes and the wiring main.go uses
// (geekdojo/geekdojo-brain#1233; Bryce, 2027-01-01: "keep the bmc host away
// from the github runners regardless of coordinator or job runner"): the
// real *runnerpools.Holds over the real *runnerpools.Grant and a
// runnerpools.Store the real catalogsync recorder recorded the runner-pool
// tile into, passed to SetNodeClaims and to bmc.ConfigureWorkflow as main
// passes runnerPoolHolds; the holds, and so the catalog install, read
// bmc.host_node_id from the real setup store as main's bmcHostSetting does.

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/bmc"
	"github.com/geekdojo/rasputin-control-plane/api/internal/catalogsync"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerpools"
	"github.com/geekdojo/rasputin-control-plane/api/internal/setup"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
	"github.com/nats-io/nats.go"
)

const (
	bcInstallRefused = "Node " + drBMC + " is the cluster's BMC host, so the runner pool's coordinator cannot run on it."
	bcHostRefused    = "Node " + drCoord + " runs the runner pool coordinator runners, so it cannot be the BMC host. Remove the coordinator's app, or choose another node."
)

// bcPlainID is a tile with no runner pool.
const bcPlainID = "plain-web"

// bcPlainTile is a catalog tile with no runner pool: the coordinator rule
// never applies to it.
func bcPlainTile() tileschema.BundleTile {
	image := "ghcr.io/geekdojo/plain-web:1@sha256:" + strings.Repeat("a", 64)
	return tileschema.BundleTile{
		Tile: tileschema.Tile{ID: bcPlainID, Name: "Plain web", Tagline: "t", Description: "d",
			Collection: tileschema.CollectionEssentials, Arch: "both", ExposureDefault: "lan-only", RAMFloorMB: 64,
			Status: tileschema.StatusAvailable},
		Compose: "services:\n  web:\n    image: " + image + "\n",
		Safety:  tileschema.SafetyFacts{Images: []string{image}},
	}
}

// bcRig is the fixture with the runner pool wired as main wires it.
type bcRig struct {
	f     *apiFixture
	c     *http.Cookie
	holds *runnerpools.Holds
	bmc   *bcSetting
}

// bcSetting reads bmc.host_node_id as main's bmcHostSetting does; once
// unread is set, every read fails.
type bcSetting struct {
	st     *setup.Store
	unread atomic.Bool
}

func (b *bcSetting) Host(ctx context.Context) (string, error) {
	if b.unread.Load() {
		return "", errors.New("database is locked")
	}
	return b.st.Get(ctx, setup.KeyBMCHostNode)
}

// FormerHosts reads bmc.former_hosts through bmc.FormerHosts, as main's
// bmcHostSetting does.
func (b *bcSetting) FormerHosts(ctx context.Context) ([]string, error) {
	if b.unread.Load() {
		return nil, errors.New("database is locked")
	}
	return bmc.FormerHosts(ctx, b.st)
}

// bcFreeStops answers every board free: no pool job runs in these tests.
type bcFreeStops struct{}

func (bcFreeStops) StopJobs(context.Context, string, string) (runnerpools.StopOutcome, error) {
	return runnerpools.StopOutcome{Freed: true}, nil
}

func newBCRig(t *testing.T) *bcRig {
	t.Helper()
	f := newAPIFixture(t)
	log := slog.New(f.logs)
	store, err := runnerpools.OpenStore(f.ctx, filepath.Join(t.TempDir(), "rasputin.db"), time.Now, log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	cat, err := catalogsync.New(t.TempDir(), stubVerifier{}, tileschema.Bundle{SchemaVersion: tileschema.ContractMajor, Version: 5,
		PublishedAt: "2027-01-01T00:00:00Z", Tiles: []tileschema.BundleTile{drPoolTile(), bcPlainTile()}}, store)
	if err != nil {
		t.Fatal(err)
	}
	f.srv.SetCatalogSync(cat, nil)
	grant, err := runnerpools.NewGrant(runnerpools.GrantDeps{Bindings: store, Pending: cat.PendingVersions, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	st := f.setupSvc.Store()
	setting := &bcSetting{st: st}
	holds, err := runnerpools.NewHolds(runnerpools.HoldsDeps{Store: store, Apps: f.appsStore, BMC: setting, Grant: grant,
		Stop: bcFreeStops{}, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	f.srv.SetNodeClaims(holds)
	f.runner.Register(bmc.ConfigureWorkflow(f.bmcSvc, f.inv, st, f.srv.BMCSessions(), nil, holds, log))
	now := time.Now().UTC()
	for _, id := range []string{drCoord, drNode, drBMC} {
		if err := f.inv.Insert(f.ctx, &proto.Node{ID: id, Role: proto.RoleCompute, Architecture: "arm64", Hostname: id + ".test",
			FirstSeen: now, LastSeen: now}); err != nil {
			t.Fatal(err)
		}
	}
	// Every node's agent acks a push.
	sub, err := f.nc.Subscribe(proto.BMCConfigureSubject("*"), func(m *nats.Msg) {
		var cmd proto.BMCConfigureCmd
		_ = json.Unmarshal(m.Data, &cmd)
		ack, _ := json.Marshal(proto.BMCConfigureAck{OK: true, ConfigHash: cmd.ConfigHash})
		_ = m.Respond(ack)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sub.Unsubscribe() })
	return &bcRig{f: f, c: f.authenticate(t), holds: holds, bmc: setting}
}

func (r *bcRig) call(t *testing.T, method, path string, body any) (int, []byte) {
	t.Helper()
	raw := ""
	if body != nil {
		b, _ := json.Marshal(body)
		raw = string(b)
	}
	w := r.f.do(t, method, path, raw, r.c)
	return w.Code, w.Body.Bytes()
}

func (r *bcRig) install(t *testing.T, node, name string) (int, []byte) {
	t.Helper()
	return r.call(t, http.MethodPost, "/api/catalog/"+drTile+"/install", map[string]any{"targetNode": node, "name": name})
}

func (r *bcRig) setBMCHost(t *testing.T, node string) {
	t.Helper()
	if err := r.f.setupSvc.Store().Set(r.f.ctx, setup.KeyBMCHostNode, node); err != nil {
		t.Fatal(err)
	}
}

// bcCoded is a coded error body.
type bcCoded struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

// refusedWith checks a coded refusal and its one log record at level.
func (r *bcRig) refusedWith(t *testing.T, code int, body []byte, status int, c, msg string, level slog.Level) {
	t.Helper()
	var got bcCoded
	if err := json.Unmarshal(body, &got); err != nil || code != status || got.Code != c || got.Error != msg {
		t.Fatalf("answer %d %s; want %d %s %q", code, body, status, c, msg)
	}
	recs := r.f.logs.withAttr("code", c)
	if len(recs) != 1 || recs[0].Level != level {
		t.Fatalf("log records for %s: %d, want one at %s", c, len(recs), level)
	}
	if n, _ := recAttr(recs[0], "node_id"); n == "" {
		t.Errorf("the %s record names no node", c)
	}
}

func (r *bcRig) appCount(t *testing.T) int {
	t.Helper()
	all, err := r.f.appsStore.List(r.f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	return len(all)
}

// TestF1233_BMCCoord_InstallOnBMCHostRefused: the catalog install of a
// runner-pool tile onto the BMC host is a 409 with the rule's sentence,
// logged at WARN, and creates no app.
func TestF1233_BMCCoord_InstallOnBMCHostRefused(t *testing.T) {
	r := newBCRig(t)
	r.setBMCHost(t, drBMC)
	code, body := r.install(t, drBMC, "runners")
	r.refusedWith(t, code, body, http.StatusConflict, codeCoordinatorOnBMCHost, bcInstallRefused, slog.LevelWarn)
	if n := r.appCount(t); n != 0 {
		t.Errorf("%d apps created", n)
	}
}

// TestF1233_BMCCoord_InstallElsewhereAllowed: with a BMC host configured,
// the same tile installs on another node.
func TestF1233_BMCCoord_InstallElsewhereAllowed(t *testing.T) {
	r := newBCRig(t)
	r.setBMCHost(t, drBMC)
	if code, body := r.install(t, drCoord, "runners"); code != http.StatusCreated {
		t.Fatalf("install on %s: %d %s", drCoord, code, body)
	}
	if n := r.appCount(t); n != 1 {
		t.Errorf("%d apps, want 1", n)
	}
}

// TestF1233_BMCCoord_InstallBMCUnreadRefused (fail closed): a BMC host
// setting that cannot be read refuses the install, never taken as "no BMC
// host": a 500 with a fixed sentence, the cause at ERROR, no app.
func TestF1233_BMCCoord_InstallBMCUnreadRefused(t *testing.T) {
	r := newBCRig(t)
	if err := r.f.setupSvc.Store().Close(); err != nil {
		t.Fatal(err)
	}
	code, body := r.install(t, drCoord, "runners")
	r.refusedWith(t, code, body, http.StatusInternalServerError, codeBMCHostUnread, msgCoordinatorBMCUnread, slog.LevelError)
	if n := r.appCount(t); n != 0 {
		t.Errorf("%d apps created", n)
	}
}

// TestF1233_BMCCoord_PlainTileOnBMCHost (F-1233-65): the rule is the
// coordinator's alone. A tile with no runner pool installs on the BMC host,
// and still installs when the BMC host setting cannot be read, because the
// setting is never asked for it.
func TestF1233_BMCCoord_PlainTileOnBMCHost(t *testing.T) {
	r := newBCRig(t)
	r.setBMCHost(t, drBMC)
	if code, body := r.call(t, http.MethodPost, "/api/catalog/"+bcPlainID+"/install", map[string]any{"targetNode": drBMC, "name": "web-a"}); code != http.StatusCreated {
		t.Fatalf("install on the BMC host %s: %d %s", drBMC, code, body)
	}
	// The holds' BMC host reader fails from here on; the plain tile never
	// asks it.
	r.bmc.unread.Store(true)
	if code, body := r.call(t, http.MethodPost, "/api/catalog/"+bcPlainID+"/install", map[string]any{"targetNode": drBMC, "name": "web-b"}); code != http.StatusCreated {
		t.Fatalf("install with the BMC host unreadable: %d %s", code, body)
	}
	if n := r.appCount(t); n != 2 {
		t.Errorf("%d apps, want 2", n)
	}
	if recs := r.f.logs.withAttr("code", codeBMCHostUnread); len(recs) != 0 {
		t.Errorf("%d %s records for a plain tile", len(recs), codeBMCHostUnread)
	}
	// The same reader does refuse the pool's coordinator.
	code, body := r.install(t, drCoord, "runners")
	r.refusedWith(t, code, body, http.StatusInternalServerError, codeBMCHostUnread, msgCoordinatorBMCUnread, slog.LevelError)
}

// TestF1233_BMCCoord_BMCHostOntoCoordinatorRefused: with a coordinator
// installed on a node, the BMC settings show the sentence for that node
// beforehand, POST /api/bmc/config is a 409 with it (WARN) and submits no
// job, and a bmc.configure job through POST /api/jobs fails with it. The
// BMC host setting is unchanged.
func TestF1233_BMCCoord_BMCHostOntoCoordinatorRefused(t *testing.T) {
	r := newBCRig(t)
	if code, body := r.install(t, drCoord, "runners"); code != http.StatusCreated {
		t.Fatalf("install: %d %s", code, body)
	}
	code, body := r.call(t, http.MethodGet, "/api/bmc/config", nil)
	var view bmcConfigView
	if err := json.Unmarshal(body, &view); code != http.StatusOK || err != nil {
		t.Fatalf("GET /api/bmc/config: %d %s", code, body)
	}
	if len(view.HostRefusals) != 1 || view.HostRefusals[drCoord] != bcHostRefused {
		t.Errorf("hostRefusals %q, want only %s's sentence", view.HostRefusals, drCoord)
	}
	req := map[string]any{"kind": "mock", "hostNodeId": drCoord, "config": map[string]any{"targets": []string{drNode}}}
	code, body = r.call(t, http.MethodPost, "/api/bmc/config", req)
	r.refusedWith(t, code, body, http.StatusConflict, codeBMCHostRunsCoordinator, bcHostRefused, slog.LevelWarn)
	if js, _ := r.f.jobsStore.ListJobs(r.f.ctx, 100); len(js) != 0 {
		t.Errorf("%d jobs submitted by the refused change", len(js))
	}
	code, body = r.call(t, http.MethodPost, "/api/jobs", map[string]any{"kind": "bmc.configure",
		"spec": map[string]any{"kind": "mock", "hostNodeId": drCoord, "config": map[string]any{"targets": []string{drNode}}, "configHash": "h"}})
	var j jobs.Job
	if err := json.Unmarshal(body, &j); code != http.StatusCreated || err != nil {
		t.Fatalf("POST /api/jobs: %d %s", code, body)
	}
	r.f.runner.Wait()
	if done := r.f.job(t, j.ID); done.Status != jobs.StatusFailed || !strings.Contains(done.Error, bcHostRefused) {
		t.Errorf("the hand-built job: %s %q", done.Status, done.Error)
	}
	if host, _ := r.f.setupSvc.Store().Get(r.f.ctx, setup.KeyBMCHostNode); host != "" {
		t.Errorf("the BMC host became %q", host)
	}
}

// TestF1233_BMCCoord_BMCHostElsewhereAllowed: with a coordinator on one
// node, another node becomes the BMC host, and the settings show no
// sentence for it.
func TestF1233_BMCCoord_BMCHostElsewhereAllowed(t *testing.T) {
	r := newBCRig(t)
	if code, body := r.install(t, drCoord, "runners"); code != http.StatusCreated {
		t.Fatalf("install: %d %s", code, body)
	}
	code, body := r.call(t, http.MethodPost, "/api/bmc/config",
		map[string]any{"kind": "mock", "hostNodeId": drNode, "config": map[string]any{"targets": []string{drBMC}}})
	var j jobs.Job
	if err := json.Unmarshal(body, &j); code != http.StatusAccepted || err != nil {
		t.Fatalf("POST /api/bmc/config: %d %s", code, body)
	}
	r.f.runner.Wait()
	if done := r.f.job(t, j.ID); done.Status != jobs.StatusSucceeded {
		t.Fatalf("the job: %s %q", done.Status, done.Error)
	}
	if host, _ := r.f.setupSvc.Store().Get(r.f.ctx, setup.KeyBMCHostNode); host != drNode {
		t.Errorf("the BMC host is %q, want %s", host, drNode)
	}
	_, body = r.call(t, http.MethodGet, "/api/bmc/config", nil)
	var view bmcConfigView
	_ = json.Unmarshal(body, &view)
	if _, ok := view.HostRefusals[drNode]; ok {
		t.Errorf("hostRefusals names %s: %q", drNode, view.HostRefusals)
	}
}

// bcNoGrant grants nothing; the failing app list is read first.
type bcNoGrant struct{}

func (bcNoGrant) Check(context.Context, *apps.App) (runnerpools.Binding, error) {
	return runnerpools.Binding{}, runnerpools.ErrNotRunnerPool
}

// bcFailingApps is an app list whose read fails.
type bcFailingApps struct{}

func (bcFailingApps) List(context.Context) ([]*apps.App, error) {
	return nil, errors.New("database is locked")
}

// TestF1233_BMCCoord_BMCHostUnreadRefused (fail closed): when whether the
// node runs a coordinator cannot be read, POST /api/bmc/config is a 500 with
// a fixed sentence and the cause at ERROR, and the settings show no
// sentence rather than a wrong one.
func TestF1233_BMCCoord_BMCHostUnreadRefused(t *testing.T) {
	r := newBCRig(t)
	log := slog.New(r.f.logs)
	store, err := runnerpools.OpenStore(r.f.ctx, filepath.Join(t.TempDir(), "rasputin.db"), time.Now, log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	failing, err := runnerpools.NewHolds(runnerpools.HoldsDeps{Store: store, Apps: bcFailingApps{}, BMC: &bcSetting{st: r.f.setupSvc.Store()},
		Grant: bcNoGrant{}, Stop: noStops{}, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	r.f.srv.SetNodeClaims(failing)
	code, body := r.call(t, http.MethodPost, "/api/bmc/config",
		map[string]any{"kind": "mock", "hostNodeId": drNode, "config": map[string]any{"targets": []string{drBMC}}})
	r.refusedWith(t, code, body, http.StatusInternalServerError, codeBMCCoordinatorUnread,
		"The control plane could not check whether "+drNode+" runs a runner pool's coordinator; nothing was changed. Try again; the api log names the cause.",
		slog.LevelError)
	if strings.Contains(string(body), "database is locked") {
		t.Errorf("the answer carries the cause: %s", body)
	}
}

// TestF1233_BMCCoord_FormerHostInstall (cases 1 and 6, the install): the
// catalog install of a runner-pool tile onto a node on the former-host list
// is a 409 with the former-host sentence; with the list unparsable, an
// install onto any node is a 500 with the fixed sentence, never allowed. No
// app is created either way.
func TestF1233_BMCCoord_FormerHostInstall(t *testing.T) {
	t.Run("listed", func(t *testing.T) {
		r := newBCRig(t)
		r.setBMCHost(t, drBMC)
		if err := r.f.setupSvc.Store().Set(r.f.ctx, bmc.KeyFormerHosts, `["`+drCoord+`"]`); err != nil {
			t.Fatal(err)
		}
		code, body := r.install(t, drCoord, "runners")
		r.refusedWith(t, code, body, http.StatusConflict, codeCoordinatorOnBMCHost,
			"Node "+drCoord+" has been the cluster's BMC host or runs a BMC, so runner-pool work cannot run on it.", slog.LevelWarn)
		if n := r.appCount(t); n != 0 {
			t.Errorf("%d apps created", n)
		}
	})
	t.Run("unreadable", func(t *testing.T) {
		r := newBCRig(t)
		r.setBMCHost(t, drBMC)
		if err := r.f.setupSvc.Store().Set(r.f.ctx, bmc.KeyFormerHosts, "not json"); err != nil {
			t.Fatal(err)
		}
		code, body := r.install(t, drNode, "runners")
		r.refusedWith(t, code, body, http.StatusInternalServerError, codeBMCHostUnread, msgCoordinatorBMCUnread, slog.LevelError)
		if n := r.appCount(t); n != 0 {
			t.Errorf("%d apps created", n)
		}
	})
}
