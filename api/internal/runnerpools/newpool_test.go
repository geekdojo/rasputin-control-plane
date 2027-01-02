package runnerpools

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/ghapp"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// The new-pool candidates read (geekdojo/geekdojo-brain#1233, api addition
// A3): the deploy drawer's node list before the pool's app exists.

// offNode is a compute node that is offline.
const offNode = "arm-off"

// newPoolCandidate is v's candidate for id.
func newPoolCandidate(t *testing.T, v NewPoolView, id string) Candidate {
	t.Helper()
	return candidateOf(t, CandidatesView{Candidates: v.Candidates}, id)
}

// rowCount is the number of rows in table.
func rowCount(t *testing.T, h *harness, table string) int {
	t.Helper()
	var n int
	if err := h.store.db.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TC-1233-53: with compute nodes of both architectures, a controlplane
// node, a storage node, the configured BMC host, the node a coordinator
// would run on, an offline compute node and a node that never reported its
// architecture, the read lists every node: the BMC host with the BMC host
// sentence, the non-compute nodes with the role sentence, the node with no
// architecture with its own sentence (the Epic's first build note), and the
// coordinator-to-be, the offline node and the other compute nodes with no
// exclusion. It answers the default reach and the egress modes, and writes
// nothing.
func TestNewPoolCandidates_TC1233_53(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, standardFloor())
	addNodes(t, h)
	// Offline: last seen a day ago. Inventory's List derives no status (the
	// api's node read does, from LastSeen), so the drawer takes OFFLINE from
	// GET /api/nodes; here the node is listed, and not refused.
	dayAgo := time.Now().UTC().Add(-24 * time.Hour)
	if err := h.inv.Insert(ctx, &proto.Node{ID: offNode, Hostname: offNode + ".test", Role: proto.RoleCompute, Architecture: "arm64",
		FirstSeen: dayAgo, LastSeen: dayAgo}); err != nil {
		t.Fatal(err)
	}
	h.bmc.set(bmcNode, nil)
	logsBefore := len(*h.log.recs)

	v, err := h.svc.NewPoolCandidates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{
		bmcNode:     fmt.Sprintf(sentBMC, bmcNode),
		cpNode:      fmt.Sprintf(sentRole, cpNode, proto.RoleControlPlane),
		storageNode: fmt.Sprintf(sentRole, storageNode, proto.RoleStorage),
		fwNode:      fmt.Sprintf(sentRole, fwNode, proto.RoleFirewall),
		noArch:      fmt.Sprintf(sentNoArchBare, noArch),
		coordNode:   "",
		armNodeA:    "",
		armNodeB:    "",
		amdNode:     "",
		offNode:     "",
	} {
		c := newPoolCandidate(t, v, id)
		if c.Excluded != want {
			t.Errorf("TC-1233-53 %s: excluded %q, want %q", id, c.Excluded, want)
		}
		if c.Member {
			t.Errorf("TC-1233-53 %s is a member of a pool that does not exist", id)
		}
	}
	if c := newPoolCandidate(t, v, offNode); c.Architecture != "arm64" || c.Hostname != offNode+".test" {
		t.Errorf("TC-1233-53 the offline node is listed as %+v", c)
	}
	if c := newPoolCandidate(t, v, amdNode); c.Architecture != "amd64" || c.Hostname != amdNode+".test" {
		t.Errorf("TC-1233-53 the amd64 node is listed as %+v", c)
	}
	if !reflect.DeepEqual(v.Reach, DefaultReach()) {
		t.Errorf("TC-1233-53 reach %+v, want DefaultReach()", v.Reach)
	}
	if !reflect.DeepEqual(v.EgressModes, EgressModes()) {
		t.Errorf("TC-1233-53 egress modes %+v", v.EgressModes)
	}
	for _, table := range []string{"runner_pools", "runner_pool_members"} {
		if n := rowCount(t, h, table); n != 0 {
			t.Errorf("TC-1233-53 the read wrote %d rows to %s", n, table)
		}
	}
	if n := len(*h.log.recs) - logsBefore; n != 0 {
		t.Errorf("TC-1233-53 the read wrote %d log records", n)
	}

	// With no BMC host configured, the same node is a plain candidate.
	h.bmc.set("", nil)
	if v, err = h.svc.NewPoolCandidates(ctx); err != nil || newPoolCandidate(t, v, bmcNode).Excluded != "" {
		t.Errorf("TC-1233-53 no BMC host: %v, %q", err, newPoolCandidate(t, v, bmcNode).Excluded)
	}
}

// The Epic's second build note: a pool takes at most 64 nodes and its job
// limit, the number picked, at most 64 jobs, so the read says so in the
// sentence the drawer shows when more than 64 nodes are picked.
// SetMembers' own refusal of 65 is pinned in TestSetMembers' "65 IDs" row.
func TestNewPoolCandidates_MaxMembers(t *testing.T) {
	h := newHarness(t, standardFloor())
	v, err := h.svc.NewPoolCandidates(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if v.MaxMembers != 64 || MaxMembers != MaxRunning {
		t.Errorf("maxMembers %d (MaxMembers %d, MaxRunning %d), want 64 each", v.MaxMembers, MaxMembers, MaxRunning)
	}
	want := "A runner pool takes at most 64 nodes, so it runs at most 64 jobs at once. Pick 64 nodes or fewer."
	if v.MaxMembersSentence != want {
		t.Errorf("maxMembersSentence %q, want %q", v.MaxMembersSentence, want)
	}
}

// A3 fails closed: a BMC host setting that cannot be read, or an inventory
// that cannot be listed, is an error with no list, never "no BMC host".
func TestNewPoolCandidates_FailsClosed(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, standardFloor())
	cause := errors.New("disk I/O error-53")
	h.bmc.set("", cause)
	v, err := h.svc.NewPoolCandidates(ctx)
	if !errors.Is(err, cause) || !errors.Is(err, errBMCHostRead) || v.Candidates != nil {
		t.Errorf("BMC setting unread: %+v, %v", v, err)
	}
	h.bmc.set("", nil)
	h.svc.d.Nodes = failingNodes{h.inv}
	if v, err := h.svc.NewPoolCandidates(ctx); !errors.Is(err, errNodesDown) || v.Candidates != nil ||
		!strings.Contains(err.Error(), "list nodes") {
		t.Errorf("inventory down: %+v, %v", v, err)
	}
}

// GrantsTile is the runner-pool grant for a tile: a tile with a recorded
// runner-pool version is granted, any other tile and the empty ID are not,
// and a store error fails closed with one ERROR record and the error
// returned (F-1233-53), so the setup can say the check failed.
func TestGrant_GrantsTile_TC1233_51(t *testing.T) {
	h := newHarness(t, standardFloor())
	if ok, err := h.grant.GrantsTile(poolTileT); !ok || err != nil {
		t.Errorf("TC-1233-51 the recorded runner-pool tile = %v, %v, want granted", ok, err)
	}
	for _, tile := range []string{"", "ordinary", "not-a-tile"} {
		if ok, err := h.grant.GrantsTile(tile); ok || err != nil {
			t.Errorf("TC-1233-51 tile %q = %v, %v, want not granted and no error", tile, ok, err)
		}
	}
	broken, err := NewGrant(GrantDeps{Bindings: failingBindings{}, Pending: h.cat.PendingVersions, Log: h.log.logger()})
	if err != nil {
		t.Fatal(err)
	}
	ok, err := broken.GrantsTile(poolTileT)
	if ok {
		t.Error("TC-1233-51 a store error granted the tile")
	}
	if err == nil || !strings.Contains(err.Error(), "disk I/O error") || !strings.Contains(err.Error(), poolTileT) {
		t.Errorf("F-1233-53 a store error returned %v, want the store's error for the tile", err)
	}
	recs := h.log.events("runnerpools.tile_grant_failed")
	if len(recs) != 1 || recs[0].Level != slog.LevelError || attrsOf(recs[0])["tile_id"] != poolTileT ||
		!strings.Contains(attrsOf(recs[0])["err"], "disk I/O error") {
		t.Errorf("TC-1233-51 %d tile_grant_failed records, want one at ERROR with tile_id and err", len(recs))
	}
}

// F-1233-53, the service: ghapp.Service over a *Grant whose store fails
// answers ErrTileGrantUnchecked, never ErrTileNotGranted, makes no GitHub
// call, and the grant logs its one ERROR record.
func TestDiscoverForTile_GrantStoreError_F1233_53(t *testing.T) {
	h := newHarness(t, standardFloor())
	broken, err := NewGrant(GrantDeps{Bindings: failingBindings{}, Pending: h.cat.PendingVersions, Log: h.log.logger()})
	if err != nil {
		t.Fatal(err)
	}
	h.grant = broken
	gh := &countingGitHub{}
	gs := h.ghapp(gh)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	_, err = gs.DiscoverForTile(context.Background(), "owner", poolTileT,
		ghapp.DiscoverRequest{ClientID: "Iv23li1", PrivateKey: secret.New(keyPEM)})
	if !errors.Is(err, ghapp.ErrTileGrantUnchecked) || errors.Is(err, ghapp.ErrTileNotGranted) {
		t.Errorf("F-1233-53 a grant store error = %v, want ErrTileGrantUnchecked and not ErrTileNotGranted", err)
	}
	if n := gh.count(); n != 0 {
		t.Errorf("F-1233-53 a grant store error reached GitHub %d times", n)
	}
	recs := h.log.events("runnerpools.tile_grant_failed")
	if len(recs) != 1 || recs[0].Level != slog.LevelError || attrsOf(recs[0])["tile_id"] != poolTileT {
		t.Errorf("F-1233-53 %d tile_grant_failed records, want one at ERROR with tile_id", len(recs))
	}
}

// F-1233-52 (TC-1233-51 through the production wiring): ghapp.Service over
// the real *Grant as its ghapp.Grants, as main.go passes runnerPoolGrant to
// newPoolCredentials. The runner-pool tile, recorded into the store by the
// real catalogsync recorder when the floor went into effect, gets past the
// grant to GitHub; an ordinary tile of the same catalog and a tile no catalog
// holds are refused ErrTileNotGranted with no GitHub call. That the
// discovery then succeeds over the route is TestRunnerPoolSetup_FunctionalDrawer.
func TestDiscoverForTile_ProductionGrant_F1233_52(t *testing.T) {
	h := newHarness(t, standardFloor())
	if h.bindingCount() == 0 {
		t.Fatal("F-1233-52 the catalog recorder recorded no runner-pool version")
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	req := func() ghapp.DiscoverRequest {
		return ghapp.DiscoverRequest{ClientID: "Iv23li1", PrivateKey: secret.New(append([]byte(nil), keyPEM...))}
	}
	gh := &countingGitHub{}
	gs := h.ghapp(gh)
	for _, tile := range []string{"ordinary", "not-a-tile", ""} {
		if _, err := gs.DiscoverForTile(context.Background(), "owner", tile, req()); !errors.Is(err, ghapp.ErrTileNotGranted) {
			t.Errorf("F-1233-52 tile %q = %v, want ErrTileNotGranted", tile, err)
		}
	}
	if n := gh.count(); n != 0 {
		t.Fatalf("F-1233-52 an ungranted tile reached GitHub %d times", n)
	}
	_, err = gs.DiscoverForTile(context.Background(), "owner", poolTileT, req())
	if errors.Is(err, ghapp.ErrTileNotGranted) || gh.count() == 0 {
		t.Errorf("F-1233-52 the recorded tile = %v after %d GitHub calls, want it past the grant to GitHub", err, gh.count())
	}
}
