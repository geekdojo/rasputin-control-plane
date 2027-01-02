package runnerpools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// F-1229-58: each member the static rule allows carries Eligible's live
// reason as NotEligibleNow, apart from #1233's Excluded, and the reason is
// the candidates endpoint's notEligibleNow field. A free member carries
// none, and a statically excluded member carries only Excluded.
func TestCandidates_F1229_58_NotEligibleNow(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	a := r.install(poolTileT)
	other := r.app(r.install(poolTileT).ID)
	r.live(coordNode, armNodeA, armNodeB, "arm-c", fwNode)
	r.lastSeen("arm-c", 10*time.Minute)
	r.poolOf(a, 4, coordNode, armNodeA, armNodeB, "arm-c", fwNode)
	r.hold(HoldFleet, "fleet-run", armNodeA)
	r.poolOf(other, 2, armNodeB)
	r.row(other, armNodeB, proto.RunnerPoolPhaseStarted, false, "", "")

	v, err := r.svc.Candidates(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []struct{ id, live string }{
		{coordNode, ""},
		{armNodeA, notEligibleNow(armNodeA, reasonFleetHold)},
		{armNodeB, notEligibleNow(armNodeB, reasonOtherPool)},
		{"arm-c", notEligibleNow("arm-c", fmt.Sprintf(reasonNotOnline, proto.StatusOffline))},
	} {
		if c := candidateOf(t, v, w.id); c.Excluded != "" || c.NotEligibleNow != w.live {
			t.Errorf("F-1229-58 %s: Excluded %q, NotEligibleNow %q; want \"\", %q", w.id, c.Excluded, c.NotEligibleNow, w.live)
		}
	}
	if c := candidateOf(t, v, fwNode); c.Excluded == "" || c.NotEligibleNow != "" {
		t.Errorf("F-1229-58 firewall: Excluded %q, NotEligibleNow %q; want the static sentence only", c.Excluded, c.NotEligibleNow)
	}
	body, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if want := `"notEligibleNow":` + mustJSON(t, notEligibleNow(armNodeA, reasonFleetHold)); !strings.Contains(string(body), want) {
		t.Errorf("F-1229-58: the response %s does not carry %s", body, want)
	}
	if strings.Count(string(body), `"notEligibleNow"`) != 3 {
		t.Errorf("F-1229-58: want notEligibleNow on exactly the three held, used and offline members: %s", body)
	}
}

// F-1229-58: with starts off (NoWorkerPath) no board has a reason of its
// own, and Candidates still answers.
func TestCandidates_F1229_58_StartsOff(t *testing.T) {
	r := newRig(t)
	a := r.install(poolTileT)
	r.live(armNodeA)
	r.poolOf(a, 2, armNodeA)
	r.svc.d.Workers = NoWorkerPath{}
	v, err := r.svc.Candidates(context.Background(), a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if c := candidateOf(t, v, armNodeA); c.NotEligibleNow != "" {
		t.Errorf("F-1229-58 starts off: NotEligibleNow %q, want none", c.NotEligibleNow)
	}
}

func mustJSON(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
