package runnerpools

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/setup"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/oklog/ulid/v2"
)

// The extra nodes the candidates tests use, beyond the harness's own.
const (
	cpNode      = "cp"
	cpNoArch    = "cp-noarch"
	storageNode = "st"
	bmcNode     = "bmc"
	armNodeC    = "arm-c"
	ghostNode   = "ghost"
	ghostCoord  = "ghost-coord"
)

// addNodes inserts the candidates tests' nodes into h's inventory.
func addNodes(t *testing.T, h *harness) {
	t.Helper()
	for _, n := range []proto.Node{
		{ID: cpNode, Role: proto.RoleControlPlane, Architecture: "arm64"},
		{ID: cpNoArch, Role: proto.RoleControlPlane},
		{ID: storageNode, Role: proto.RoleStorage, Architecture: "arm64"},
		{ID: bmcNode, Role: proto.RoleCompute, Architecture: "arm64"},
		{ID: armNodeC, Role: proto.RoleCompute, Architecture: "arm64"},
		{ID: "bmc-amd", Role: proto.RoleCompute, Architecture: "amd64"},
	} {
		n.Hostname, n.FirstSeen, n.LastSeen = n.ID+".test", time.Now().UTC(), time.Now().UTC()
		if err := h.inv.Insert(context.Background(), &n); err != nil {
			t.Fatal(err)
		}
	}
}

// candidateOf is v's candidate for id.
func candidateOf(t *testing.T, v CandidatesView, id string) Candidate {
	t.Helper()
	for _, c := range v.Candidates {
		if c.NodeID == id {
			return c
		}
	}
	t.Fatalf("no candidate %s in %+v", id, v.Candidates)
	return Candidate{}
}

// installOn is install(poolTileT) with the coordinator on node target.
func (h *harness) installOn(target string) *apps.App {
	h.t.Helper()
	bt, _ := h.bundleTile(poolTileT)
	now := time.Now().UTC()
	a := &apps.App{ID: ulid.Make().String(), Name: "app-" + strings.ToLower(ulid.Make().String()[20:]), ComposeYAML: bt.Compose,
		TargetNode: target, SourceTile: poolTileT, ComposeCatalogVersion: h.cat.Current().Version, LastStatus: proto.AppStatusStopped,
		CreatedAt: now, UpdatedAt: now}
	if err := h.apps.Create(context.Background(), a); err != nil {
		h.t.Fatal(err)
	}
	return h.app(a.ID)
}

// The sentences of today's SetMembers, word for word.
const (
	sentAbsent     = "Node %s is not a node of this cluster."
	sentRole       = "Node %s is a %s node; a runner pool takes compute nodes only."
	sentNoArch     = "Node %s has not reported its architecture; this pool runs arm64."
	sentOtherArch  = "Node %s is an %s node; this pool runs arm64."
	sentBMC        = "Node %s is the cluster's BMC host, so it cannot also be one of its boards."
	sentNoArchBare = "Node %s has not reported its architecture."
)

// exclusionRow is one TC-1233-24 row: the node, the BMC host configured,
// whether the app's coordinator is absent from inventory, and the sentence.
type exclusionRow struct {
	name, id, bmc string
	ghostCoord    bool
	want          string
}

func exclusionRows() []exclusionRow {
	return []exclusionRow{
		{name: "absent", id: ghostNode, want: fmt.Sprintf(sentAbsent, ghostNode)},
		{name: "controlplane", id: cpNode, want: fmt.Sprintf(sentRole, cpNode, proto.RoleControlPlane)},
		{name: "storage", id: storageNode, want: fmt.Sprintf(sentRole, storageNode, proto.RoleStorage)},
		{name: "no architecture", id: noArch, want: fmt.Sprintf(sentNoArch, noArch)},
		{name: "another architecture", id: amdNode, want: fmt.Sprintf(sentOtherArch, amdNode, "amd64")},
		// Any compute node can be a board, the coordinator's own included
		// (Bryce, 2027-01-01).
		{name: "coordinator", id: coordNode, want: ""},
		{name: "BMC host", id: bmcNode, bmc: bmcNode, want: fmt.Sprintf(sentBMC, bmcNode)},
		{name: "eligible", id: armNodeB, want: ""},
		// The combined rows get today's order.
		{name: "controlplane with no architecture", id: cpNoArch, want: fmt.Sprintf(sentRole, cpNoArch, proto.RoleControlPlane)},
		{name: "coordinator absent from inventory", id: ghostCoord, ghostCoord: true, want: fmt.Sprintf(sentAbsent, ghostCoord)},
		{name: "BMC host of another architecture", id: "bmc-amd", bmc: "bmc-amd", want: fmt.Sprintf(sentBMC, "bmc-amd")},
	}
}

// runExclusions checks each row through both SetMembers and Candidates on
// an arm64 pool, and returns nothing: failures are reported on t.
func runExclusions(t *testing.T, h *harness, rows []exclusionRow, tag string) {
	t.Helper()
	ctx := context.Background()
	app := h.install(poolTileT)
	h.pool(app, 0)
	ghost := h.installOn(ghostCoord)
	h.pool(ghost, 0)
	// The absent coordinator shows in Candidates only as a member already
	// stored, as an earlier release could have written it.
	if _, err := h.store.SetMembers(ctx, ghost.ID, ulid.Make().String(), "arm64", []string{ghostCoord}, time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		a := app
		if r.ghostCoord {
			a = ghost
		}
		if h.bmc != nil {
			h.bmc.set(r.bmc, nil)
		}
		before, _, _ := h.store.Pool(ctx, a.ID)
		_, err := h.svc.SetMembers(ctx, a.ID, "arm64", []string{r.id})
		got := ownerErr(t, err)
		if got != r.want {
			t.Errorf("%s %s: SetMembers %q, want %q", tag, r.name, got, r.want)
		}
		if r.want == "" {
			// Put the pool back, so the next row sees the same members.
			if _, err := h.svc.SetMembers(ctx, a.ID, "arm64", before.Members); err != nil {
				t.Fatal(err)
			}
		}
		v, err := h.svc.Candidates(ctx, a.ID)
		if err != nil {
			t.Fatalf("%s %s: Candidates: %v", tag, r.name, err)
		}
		if r.id == ghostNode {
			// Inventory has no such node and it is no member, so Candidates
			// does not list it; memberRefusal is what it would show.
			if got := memberRefusal(ghostNode, nil, hostFacts{BMCHost: r.bmc}, "arm64"); got != r.want {
				t.Errorf("%s %s: memberRefusal %q, want %q", tag, r.name, got, r.want)
			}
			continue
		}
		if c := candidateOf(t, v, r.id); c.Excluded != r.want {
			t.Errorf("%s %s: Candidates %q, want %q", tag, r.name, c.Excluded, r.want)
		}
	}
}

// TC-1233-24: one table feeds SetMembers and Candidates, and each
// candidate's exclusion is SetMembers' refusal for that node, in today's
// order (F-1233-13).
func TestCandidates_TC1233_24_SameRuleAsSetMembers(t *testing.T) {
	h := newHarness(t, standardFloor())
	addNodes(t, h)
	runExclusions(t, h, exclusionRows(), "TC-1233-24")
}

// TC-1233-43 and TC-1233-48: neverAllowed refuses exactly non-compute
// roles and the configured BMC host, and reads nothing else: the
// coordinator's node is not its question (Bryce, 2027-01-01).
func TestNeverAllowed_TC1233_43_48(t *testing.T) {
	f := hostFacts{BMCHost: "b"}
	compute := func(id string) *proto.Node {
		return &proto.Node{ID: id, Role: proto.RoleCompute, Architecture: "arm64"}
	}
	if got := neverAllowed("x", nil, f); got != "" {
		t.Errorf("TC-1233-43 another ID with no node: %q", got)
	}
	for _, r := range proto.AllRoles {
		if r == proto.RoleCompute {
			continue
		}
		n := &proto.Node{ID: "x", Role: r, Architecture: "arm64"}
		if got := neverAllowed("x", n, f); got != fmt.Sprintf(sentRole, "x", r) {
			t.Errorf("TC-1233-43 role %s: %q", r, got)
		}
	}
	if got := neverAllowed("b", compute("b"), f); got != "Node b is the cluster's BMC host, so it cannot also be one of its boards." {
		t.Errorf("TC-1233-43 the BMC host: %q", got)
	}
	if got := neverAllowed("x", compute("x"), f); got != "" {
		t.Errorf("TC-1233-43 an ordinary compute node: %q", got)
	}
	if got := neverAllowed("b", compute("b"), hostFacts{}); got != "" {
		t.Errorf("TC-1233-43 an empty BMCHost excluded %q", got)
	}
	// TC-1233-48: the rule's only inputs are the ID, the node and hostFacts'
	// two fields: the BMC host and the nodes barred for good for having been
	// the BMC host or run a BMC (F-1233-73), which are the BMC host's own case.
	if n := reflect.TypeFor[hostFacts]().NumField(); n != 2 {
		t.Errorf("TC-1233-48 hostFacts has %d fields, want BMCHost and FormerHosts only", n)
	}
}

// TC-1233-26: before a pool exists, the grant's architectures come from the
// recorded version, no node is refused for its architecture, and a node with
// none reported gets a complete sentence with no pool clause (F-1233-16).
// Once an arm64 pool exists, SetMembers' sentences apply word for word.
func TestCandidates_TC1233_26_BeforeAPoolExists(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, standardFloor())
	app := h.install(poolTileT)
	// The current tile now lists only arm64; the app's recorded version has
	// both.
	armOnly := poolTile(poolTileT, "v6", "6")
	armOnly.Tile.Arch = "arm64"
	armOnly.Tile.RunnerPool.Coordinator.Platforms = armOnly.Tile.RunnerPool.Coordinator.Platforms[:1]
	armOnly.Tile.RunnerPool.Worker.Platforms = armOnly.Tile.RunnerPool.Worker.Platforms[:1]
	applyCatalog(t, h.cat, catalogOf(6, armOnly, ordinaryTile("ordinary")))
	if bt, _ := h.bundleTile(poolTileT); len(bt.Tile.RunnerPool.Worker.Platforms) != 1 {
		t.Fatalf("the current tile lists %v, want arm64 alone", bt.Tile.RunnerPool.Worker.Platforms)
	}

	v, err := h.svc.View(ctx, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(v.Grant.Arches, []string{"arm64", "amd64"}) {
		t.Errorf("TC-1233-26 Grant.Arches %v, want [arm64 amd64]", v.Grant.Arches)
	}
	cv, err := h.svc.Candidates(ctx, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cv.PoolArch != "" {
		t.Errorf("TC-1233-26 PoolArch %q before a pool", cv.PoolArch)
	}
	for _, c := range cv.Candidates {
		if strings.Contains(c.Excluded, "this pool runs") {
			t.Errorf("TC-1233-26 %s carries a pool clause before a pool: %q", c.NodeID, c.Excluded)
		}
		if c.Excluded != "" && !strings.HasSuffix(c.Excluded, ".") {
			t.Errorf("TC-1233-26 %s: %q does not end with a full stop", c.NodeID, c.Excluded)
		}
	}
	if c := candidateOf(t, cv, amdNode); c.Excluded != "" || c.Architecture != "amd64" {
		t.Errorf("TC-1233-26 the amd64 node before a pool: %+v", c)
	}
	if c := candidateOf(t, cv, noArch); c.Excluded != fmt.Sprintf(sentNoArchBare, noArch) {
		t.Errorf("TC-1233-26 the unreported node: %q", c.Excluded)
	}
	if _, err := h.svc.SetMembers(ctx, app.ID, "arm64", []string{armNodeA}); err != nil {
		t.Fatal(err)
	}
	cv, err = h.svc.Candidates(ctx, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if c := candidateOf(t, cv, amdNode); c.Excluded != fmt.Sprintf(sentOtherArch, amdNode, "amd64") {
		t.Errorf("TC-1233-26 the amd64 node after: %q", c.Excluded)
	}
	if c := candidateOf(t, cv, noArch); c.Excluded != fmt.Sprintf(sentNoArch, noArch) {
		t.Errorf("TC-1233-26 the unreported node after: %q", c.Excluded)
	}
	if c := candidateOf(t, cv, armNodeA); !c.Member || c.Excluded != "" || c.Hostname != armNodeA+".test" {
		t.Errorf("TC-1233-26 the member: %+v", c)
	}
}

// TC-1233-27: a new pool's view starts from the most secure settings, and
// each egress mode says in a full sentence what a job can reach.
func TestView_TC1233_27_DefaultsAndEgressModes(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, standardFloor())
	app := h.install(poolTileT)
	h.pool(app, 0)
	v, err := h.svc.View(ctx, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if v.Reach.Home || v.Reach.Mesh || v.Reach.Console || v.Reach.EgressMode != proto.RunnerEgressGitHub {
		t.Errorf("TC-1233-27 reach %+v", v.Reach)
	}
	var modes []string
	for _, m := range v.EgressModes {
		modes = append(modes, m.Mode)
		if m.Recommended != (m.Mode == proto.RunnerEgressGitHub) {
			t.Errorf("TC-1233-27 %s recommended=%v", m.Mode, m.Recommended)
		}
		for _, want := range []string{"A job can reach", "Only ports 80 and 443 pass", "private, cluster, link-local and metadata addresses stay refused"} {
			if !strings.Contains(m.Reaches, want) {
				t.Errorf("TC-1233-27 %s: %q lacks %q", m.Mode, m.Reaches, want)
			}
		}
		if !strings.HasSuffix(m.Reaches, ".") {
			t.Errorf("TC-1233-27 %s: not a sentence", m.Mode)
		}
	}
	if !slices.Equal(modes, []string{proto.RunnerEgressGitHub, proto.RunnerEgressRegistries, proto.RunnerEgressOpen}) {
		t.Errorf("TC-1233-27 modes %v", modes)
	}
}

// submitMembers runs set_members through a real job runner and returns the
// finished job.
func submitMembers(t *testing.T, h *harness, appID string, ids []string) (string, string) {
	t.Helper()
	ctx := context.Background()
	r, js, _ := realRunner(t, h)
	j, err := r.Submit(ctx, SetMembersKind, setMembersSpec{AppID: appID, Arch: "arm64", NodeIDs: ids}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	r.Wait()
	got, err := js.GetJob(ctx, j.ID)
	if err != nil || got == nil {
		t.Fatalf("read job: %v, %v", got, err)
	}
	return j.ID, got.Error
}

// TC-1233-44: set_members refuses the configured BMC host as an owner
// refusal, changing nothing; the same list without it succeeds.
func TestSetMembers_TC1233_44_RefusesTheBMCHost(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, standardFloor())
	app := h.install(poolTileT)
	before := h.pool(app, 0)
	h.bmc.set(armNodeB, nil)
	_, err := h.svc.SetMembers(ctx, app.ID, "arm64", []string{armNodeA, armNodeB})
	var or *OwnerRefusal
	if !errors.As(err, &or) || or.Error() != fmt.Sprintf(sentBMC, armNodeB) {
		t.Errorf("TC-1233-44 %v, want the BMC host sentence as an OwnerRefusal", err)
	}
	if _, msg := submitMembers(t, h, app.ID, []string{armNodeA, armNodeB}); msg != fmt.Sprintf(sentBMC, armNodeB) {
		t.Errorf("TC-1233-44 the job's failure %q", msg)
	}
	if after, _, _ := h.store.Pool(ctx, app.ID); after.Generation != before.Generation || !slices.Equal(after.Members, before.Members) {
		t.Errorf("TC-1233-44 the pool changed: %+v", after)
	}
	if _, err := h.svc.SetMembers(ctx, app.ID, "arm64", []string{armNodeA}); err != nil {
		t.Errorf("TC-1233-44 the list without B: %v", err)
	}
}

// setupBMC is bmcHostSetting's read (api/cmd/rasputin-api/roster_wiring.go),
// over a real setup.Store.
type setupBMC struct{ store *setup.Store }

func (b setupBMC) Host(ctx context.Context) (string, error) {
	return b.store.Get(ctx, setup.KeyBMCHostNode)
}

// FormerHosts is the empty list: bmc.FormerHosts, the list's one parser,
// cannot be imported here (bmc imports runnerpools), and nothing these tests
// run writes bmc.former_hosts.
func (setupBMC) FormerHosts(context.Context) ([]string, error) { return nil, nil }

// TC-1233-45: with bmc.host_node_id never set, the real store answers
// "", nil and nothing extra is refused: every row but the BMC host's gives
// the previous release's answer.
func TestSetMembers_TC1233_45_NoBMCHostConfigured(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, standardFloor())
	addNodes(t, h)
	st, err := setup.OpenStore(ctx, filepath.Join(t.TempDir(), "setup.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if host, err := (setupBMC{st}).Host(ctx); host != "" || err != nil {
		t.Fatalf("TC-1233-45 Host = %q, %v; want \"\", nil", host, err)
	}
	h.svc.d.BMC = setupBMC{st}
	fake := h.bmc
	h.bmc = nil
	var rows []exclusionRow
	for _, r := range exclusionRows() {
		if r.bmc == "" {
			rows = append(rows, r)
		}
	}
	// The BMC host candidates, with no BMC host configured, are ordinary
	// compute boards again, or refused for their architecture alone.
	rows = append(rows, exclusionRow{name: "the would-be BMC host", id: bmcNode, want: ""},
		exclusionRow{name: "the would-be amd64 BMC host", id: "bmc-amd", want: fmt.Sprintf(sentOtherArch, "bmc-amd", "amd64")})
	runExclusions(t, h, rows, "TC-1233-45")
	h.bmc = fake
}

// TC-1233-46 (a) and (b): a BMC host setting that cannot be read refuses
// every set_members in one plain sentence, changes nothing, and logs the
// cause at ERROR under the job's own ID.
func TestSetMembers_TC1233_46_BMCSettingUnread(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, standardFloor())
	app := h.install(poolTileT)
	before := h.pool(app, 0)
	cause := errors.New("disk I/O error-46")
	h.bmc.set("", cause)

	jobID, msg := submitMembers(t, h, app.ID, []string{armNodeB})
	if msgBMCHostUnread != "The boards were not changed, because the cluster's BMC host setting could not be read. Try again; the api log names the cause." {
		t.Errorf("TC-1233-46 msgBMCHostUnread is %q", msgBMCHostUnread)
	}
	if msg != "The boards were not changed, because the cluster's BMC host setting could not be read. Try again; the api log names the cause." {
		t.Errorf("TC-1233-46 (a) the job's failure %q", msg)
	}
	if strings.Contains(msg, "runnerpools:") || strings.Contains(msg, cause.Error()) {
		t.Errorf("TC-1233-46 (a) the failure carries the cause: %q", msg)
	}
	recs := h.log.events("runnerpools.bmc_host_unread")
	if len(recs) != 1 || recs[0].Level != slog.LevelError {
		t.Fatalf("TC-1233-46 (a) %d records", len(recs))
	}
	a := attrsOf(recs[0])
	if a["app_id"] != app.ID || a["job_id"] != jobID || a["err"] != cause.Error() {
		t.Errorf("TC-1233-46 (a) record %v, want job_id %s", a, jobID)
	}
	for name, ids := range map[string][]string{"no BMC host in it": {armNodeA}, "empty": {}, "a repeated node": {armNodeA, armNodeA}} {
		if got := ownerErr(t, func() error { _, err := h.svc.SetMembers(ctx, app.ID, "arm64", ids); return err }()); got != msgBMCHostUnread {
			t.Errorf("TC-1233-46 (b) %s: %q", name, got)
		}
	}
	if after, _, _ := h.store.Pool(ctx, app.ID); after.Generation != before.Generation || !slices.Equal(after.Members, before.Members) {
		t.Errorf("TC-1233-46 the pool changed: %+v", after)
	}
	// (c)'s service half: Candidates fails rather than list a node as allowed.
	if v, err := h.svc.Candidates(ctx, app.ID); !errors.Is(err, cause) || v.Candidates != nil {
		t.Errorf("TC-1233-46 (c) Candidates %+v, %v", v, err)
	}
}

// TC-1233-47 (a), (b), (d) and TC-1233-41's pool half: a member that later
// becomes the BMC host shows as excluded, can be removed, and blocks only a
// save that keeps it; the limit, the network and the view still work.
func TestCandidates_TC1233_47_MemberBecomesBMCHost(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, standardFloor())
	addNodes(t, h)
	app := h.install(poolTileT)
	if _, err := h.svc.SetMembers(ctx, app.ID, "arm64", []string{armNodeA, armNodeB}); err != nil {
		t.Fatal(err)
	}
	h.bmc.set(armNodeA, nil)
	v, err := h.svc.Candidates(ctx, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if c := candidateOf(t, v, armNodeA); !c.Member || c.Excluded != fmt.Sprintf(sentBMC, armNodeA) {
		t.Errorf("TC-1233-47 (a) %+v", c)
	}
	if _, err := h.svc.View(ctx, app.ID); err != nil {
		t.Errorf("TC-1233-41 View: %v", err)
	}
	if _, err := h.svc.SetMaxRunning(ctx, app.ID, 0); err != nil {
		t.Errorf("TC-1233-47 (d) set_limit: %v", err)
	}
	if _, err := h.svc.SetReach(ctx, app.ID, DefaultReach(), false); err != nil {
		t.Errorf("TC-1233-47 (d) set_network: %v", err)
	}
	if got := ownerErr(t, func() error {
		_, err := h.svc.SetMembers(ctx, app.ID, "arm64", []string{armNodeA, armNodeB, armNodeC})
		return err
	}()); got != fmt.Sprintf(sentBMC, armNodeA) {
		t.Errorf("TC-1233-47 (b) [A, B, C]: %q", got)
	}
	p, err := h.svc.SetMembers(ctx, app.ID, "arm64", []string{armNodeB, armNodeC})
	if err != nil || !slices.Equal(p.Members, []string{armNodeB, armNodeC}) {
		t.Errorf("TC-1233-47 (b) [B, C]: %+v, %v", p, err)
	}
}

// New refuses a nil BMC host reader.
func TestNew_TC1233_RefusesANilBMC(t *testing.T) {
	h := newHarness(t, standardFloor())
	d := h.svc.d
	d.BMC = nil
	if _, err := New(d); err == nil || !strings.Contains(err.Error(), "BMC") {
		t.Errorf("New with no BMC = %v", err)
	}
}

// Candidates answers ErrNoApp for an absent app, and an inventory failure
// as an error.
func TestCandidates_Failures(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, standardFloor())
	if _, err := h.svc.Candidates(ctx, ulid.Make().String()); !errors.Is(err, ErrNoApp) {
		t.Errorf("absent app: %v", err)
	}
	app := h.install(poolTileT)
	h.svc.d.Nodes = failingNodes{h.inv}
	if _, err := h.svc.Candidates(ctx, app.ID); !errors.Is(err, errNodesDown) {
		t.Errorf("inventory down: %v", err)
	}
}

var errNodesDown = errors.New("inventory down")

// failingNodes fails List and reads Get from the real inventory.
type failingNodes struct{ NodeReader }

func (failingNodes) List(context.Context) ([]*proto.Node, error) { return nil, errNodesDown }
