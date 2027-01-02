package runnerpools

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/oklog/ulid/v2"
)

// The BMC host and the runner pool's coordinator are kept apart in both
// directions (geekdojo/geekdojo-brain#1233; Bryce, 2027-01-01: "keep the bmc
// host away from the github runners regardless of coordinator or job
// runner"). The api tests prove the same through the routes and wiring.

// TestF1233_BMCCoord_CoordinatorRefusal: a coordinator is refused on the BMC
// host, with its own sentence from the source the boards rule uses, and
// nowhere else. The host comes from the Holds' injected BMC reader, the one
// the boards rule reads (F-1233-63), and a failed read is an error, never
// "no BMC host".
func TestF1233_BMCCoord_CoordinatorRefusal(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	for _, c := range []struct {
		name, node, bmc, want string
	}{
		{"on the BMC host", "bmc-1", "bmc-1", "Node bmc-1 is the cluster's BMC host, so the runner pool's coordinator cannot run on it."},
		{"another node", "n1", "bmc-1", ""},
		{"no BMC host configured", "n1", "", ""},
		{"an empty node is not the unset BMC host", "", "", ""},
	} {
		r.bmc.set(c.bmc, nil)
		got, err := r.holds.CoordinatorRefusal(ctx, c.node)
		if err != nil || got != c.want {
			t.Errorf("%s: %q %v, want %q", c.name, got, err, c.want)
		}
	}
	// Fail closed: an unreadable setting is an error with no sentence.
	r.bmc.set("", errors.New("database is locked"))
	if got, err := r.holds.CoordinatorRefusal(ctx, "bmc-1"); err == nil || got != "" {
		t.Errorf("an unreadable BMC host: %q %v, want an error", got, err)
	}
	// One sentence source: the boards rule reads the same format.
	if got, want := neverAllowed("bmc-1", &proto.Node{ID: "bmc-1", Role: proto.RoleCompute}, hostFacts{BMCHost: "bmc-1"}),
		"Node bmc-1 is the cluster's BMC host, so it cannot also be one of its boards."; got != want {
		t.Errorf("neverAllowed BMC host: %q, want %q", got, want)
	}
}

// errGrant is a grant whose store read fails.
type errGrant struct{}

func (errGrant) Check(context.Context, *apps.App) (Binding, error) {
	return Binding{}, errors.New("database is locked")
}

// TestF1233_BMCCoord_BMCHostRefusals: a node running a coordinator (granted,
// or its record pending) cannot become the BMC host, with a sentence saying
// to remove its app or choose another node; a node running only another app
// can; a failed read is an error, never "no coordinator".
func TestF1233_BMCCoord_BMCHostRefusals(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	coord := r.installOn(armNodeA) // a granted runner-pool version
	pending := r.installOn(armNodeB)
	now := time.Now().UTC()
	plain := &apps.App{ID: ulid.Make().String(), Name: "gitea", ComposeYAML: "services:\n  x:\n    image: gitea\n", TargetNode: "arm-c",
		LastStatus: proto.AppStatusStopped, CreatedAt: now, UpdatedAt: now}
	if err := r.apps.Create(ctx, plain); err != nil {
		t.Fatal(err)
	}
	r.holds.d.Grant = fakeGrant{coord.ID: nil, pending.ID: &GrantRefusal{Err: ErrRecordPending, Reason: "pending"}}

	got, err := r.holds.BMCHostRefusals(ctx, []string{armNodeA, armNodeB, "arm-c", coordNode})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		armNodeA: "Node " + armNodeA + " runs the runner pool coordinator " + coord.Name + ", so it cannot be the BMC host. Remove the coordinator's app, or choose another node.",
		armNodeB: "Node " + armNodeB + " runs the runner pool coordinator " + pending.Name + ", so it cannot be the BMC host. Remove the coordinator's app, or choose another node.",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("refusals\n got %q\nwant %q", got, want)
	}
	// Only the nodes asked about are answered.
	if got, err := r.holds.BMCHostRefusals(ctx, []string{"arm-c"}); err != nil || len(got) != 0 {
		t.Errorf("a node running another app: %q %v", got, err)
	}

	// Fail closed: the grant's read, then the app list.
	r.holds.d.Grant = errGrant{}
	if got, err := r.holds.BMCHostRefusals(ctx, []string{armNodeA}); err == nil || got != nil {
		t.Errorf("a failed grant check: %q %v, want an error", got, err)
	}
	r.holds.d.Grant = fakeGrant{}
	r.holds.d.Apps = failingApps{}
	if got, err := r.holds.BMCHostRefusals(ctx, []string{armNodeA}); err == nil || got != nil {
		t.Errorf("a failed app list: %q %v, want an error", got, err)
	}
}

// TestF1233_BMCCoord_NewPoolCoordinatorExclusion: the new-pool candidates
// carry, per node, why it cannot run the coordinator: the BMC host's
// sentence, and nothing for any other node.
func TestF1233_BMCCoord_NewPoolCoordinatorExclusion(t *testing.T) {
	r := newRig(t)
	r.bmc.set(armNodeA, nil)
	v, err := r.svc.NewPoolCandidates(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	seen := false
	for _, c := range v.Candidates {
		want := ""
		if c.NodeID == armNodeA {
			want, seen = "Node "+armNodeA+" is the cluster's BMC host, so the runner pool's coordinator cannot run on it.", true
		}
		if c.CoordinatorExclusion != want {
			t.Errorf("%s: coordinatorExclusion %q, want %q", c.NodeID, c.CoordinatorExclusion, want)
		}
	}
	if !seen {
		t.Fatalf("no candidate for the BMC host %s", armNodeA)
	}
}

// The former-host sentences, word for word (F-1233-73).
const (
	sentFormerBoard = "Node %s is still switching off from being the cluster's BMC host, so it cannot be one of its boards yet."
	sentFormerCoord = "Node %s is still switching off from being the cluster's BMC host, so the runner pool's coordinator cannot run on it yet."
)

// TestF1233_BMCCoord_OldHostRules: a former BMC host still switching off is
// refused by both rules, with sentences from the same source as the BMC
// host's: as a board by SetMembers, the candidates and the new-pool
// candidates, and as the coordinator's node by CoordinatorRefusal and
// CoordinatorExclusion. The current BMC host keeps its own sentence; any
// other node is allowed.
func TestF1233_BMCCoord_OldHostRules(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	app := r.install(poolTileT)
	r.bmc.set(armNodeB, nil)
	r.bmc.setFormer([]string{armNodeA}, nil)

	if got, err := r.holds.CoordinatorRefusal(ctx, armNodeA); err != nil || got != fmt.Sprintf(sentFormerCoord, armNodeA) {
		t.Errorf("coordinator on the former host: %q %v", got, err)
	}
	if got, err := r.holds.CoordinatorRefusal(ctx, armNodeB); err != nil || got != fmt.Sprintf(msgBMCHostCoordinator, armNodeB) {
		t.Errorf("coordinator on the BMC host: %q %v", got, err)
	}
	if got, err := r.holds.CoordinatorRefusal(ctx, coordNode); err != nil || got != "" {
		t.Errorf("coordinator elsewhere: %q %v", got, err)
	}
	if got := ownerErr(t, func() error { _, err := r.svc.SetMembers(ctx, app.ID, "arm64", []string{armNodeA}); return err }()); got != fmt.Sprintf(sentFormerBoard, armNodeA) {
		t.Errorf("SetMembers with the former host: %q", got)
	}
	v, err := r.svc.Candidates(ctx, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range v.Candidates {
		if c.NodeID == armNodeA && c.Excluded != fmt.Sprintf(sentFormerBoard, armNodeA) {
			t.Errorf("candidates: the former host %q", c.Excluded)
		}
	}
	nv, err := r.svc.NewPoolCandidates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range nv.Candidates {
		if c.NodeID != armNodeA {
			continue
		}
		if c.Excluded != fmt.Sprintf(sentFormerBoard, armNodeA) || c.CoordinatorExclusion != fmt.Sprintf(sentFormerCoord, armNodeA) {
			t.Errorf("new-pool candidate for the former host: %q / %q", c.Excluded, c.CoordinatorExclusion)
		}
	}
	if _, err := r.svc.SetMembers(ctx, app.ID, "arm64", []string{coordNode}); err != nil {
		t.Errorf("SetMembers with another node: %v", err)
	}
}

// TestF1233_BMCCoord_OldHostMemberNoJobs (case 7, the rule): an old host that
// is already one of a pool's boards is excluded from job eligibility with
// the former-host sentence, and the pool's other board stays eligible. Once
// it is off the list, it is eligible again. The production wiring is proven
// in api/cmd/rasputin-api/bmc_oldhost_1233_test.go.
func TestF1233_BMCCoord_OldHostMemberNoJobs(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	a := r.install(poolTileT)
	r.live(armNodeA, armNodeB)
	r.poolOf(a, 5, armNodeA, armNodeB)
	r.bmc.set("arm-c", nil)
	r.bmc.setFormer([]string{armNodeA}, nil)
	n, excl, err := r.svc.Eligible(ctx, r.settings(a))
	if err != nil {
		t.Fatal(err)
	}
	if got := reasonsOf(excl); n != 1 || got[armNodeA] != fmt.Sprintf(sentFormerBoard, armNodeA) || got[armNodeB] != "" {
		t.Errorf("eligible %d, reasons %q; want 1, the former host excluded", n, got)
	}
	r.bmc.setFormer(nil, nil)
	if n, excl, err := r.svc.Eligible(ctx, r.settings(a)); err != nil || n != 2 || len(excl) != 0 {
		t.Errorf("after the ack: %d %q %v, want both eligible", n, reasonsOf(excl), err)
	}
}

// TestF1233_BMCCoord_OldHostUnreadableList (case 3, the rules): a former-host
// list that cannot be read fails closed everywhere it is read: SetMembers
// refuses with the fixed sentence, the candidates, the coordinator rule and
// job eligibility answer errors, never "no former host".
func TestF1233_BMCCoord_OldHostUnreadableList(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	a := r.install(poolTileT)
	r.live(armNodeA, armNodeB)
	r.poolOf(a, 5, armNodeA, armNodeB)
	set := r.settings(a)
	r.bmc.setFormer(nil, errors.New("bmc: parse bmc.former_hosts: invalid character"))
	if got := ownerErr(t, func() error { _, err := r.svc.SetMembers(ctx, a.ID, "arm64", []string{armNodeB}); return err }()); got != msgBMCHostUnread {
		t.Errorf("SetMembers: %q, want %q", got, msgBMCHostUnread)
	}
	if _, err := r.svc.Candidates(ctx, a.ID); err == nil {
		t.Error("Candidates answered with the list unreadable")
	}
	if _, err := r.svc.NewPoolCandidates(ctx); err == nil {
		t.Error("NewPoolCandidates answered with the list unreadable")
	}
	if got, err := r.holds.CoordinatorRefusal(ctx, coordNode); err == nil || got != "" {
		t.Errorf("CoordinatorRefusal: %q %v, want an error", got, err)
	}
	if n, _, err := r.svc.Eligible(ctx, set); err == nil || n != 0 {
		t.Errorf("Eligible: %d %v, want an error", n, err)
	}
}
