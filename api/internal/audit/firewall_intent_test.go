package audit

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// TC-324-01: an update names exactly the fields that changed; reordered keys
// and changed whitespace are not changes, and both states are carried whole.
func TestIntentChange_TC324_01_Update(t *testing.T) {
	before := &IntentState{Kind: "firewall_rule", Name: "a", Enabled: true,
		Spec: json.RawMessage(`{"src":"wan","target":"accept","destPort":"22"}`)}
	after := &IntentState{Kind: "firewall_rule", Name: "b", Enabled: false,
		Spec: json.RawMessage(`{ "destPort" : "2222",
		  "target":"accept",   "src": "wan" }`)}
	d := IntentChange(before, after)
	if want := []string{"name", "enabled", "spec.destPort"}; !slices.Equal(d.Changed, want) {
		t.Errorf("Changed %v, want %v", d.Changed, want)
	}
	if d.Before != before || d.After != after {
		t.Errorf("states not carried: %+v", d)
	}
}

// TC-324-02: a create has no before and a delete no after; alsoChanged is
// appended.
func TestIntentChange_TC324_02_CreateAndDelete(t *testing.T) {
	st := &IntentState{Kind: "port_forward", Name: "web", Enabled: true, Spec: json.RawMessage(`{"wanPort":80}`)}
	for name, c := range map[string]struct {
		d    FirewallIntentDetail
		want string
	}{
		"create": {IntentChange(nil, st, "spec.secret"),
			`{"after":{"kind":"port_forward","name":"web","enabled":true,"spec":{"wanPort":80}},"changed":["kind","name","enabled","spec.wanPort","spec.secret"]}`},
		"delete": {IntentChange(st, nil),
			`{"before":{"kind":"port_forward","name":"web","enabled":true,"spec":{"wanPort":80}},"changed":["kind","name","enabled","spec.wanPort"]}`},
	} {
		b, err := json.Marshal(c.d)
		if err != nil {
			t.Fatal(err)
		}
		if string(b) != c.want {
			t.Errorf("%s: %s, want %s", name, b, c.want)
		}
	}
}

// A spec that is not a JSON object is compared whole.
func TestIntentChange_NonObjectSpec(t *testing.T) {
	a := &IntentState{Kind: "k", Spec: json.RawMessage(`[1]`)}
	b := &IntentState{Kind: "k", Spec: json.RawMessage(`[2]`)}
	if d := IntentChange(a, b); !slices.Equal(d.Changed, []string{"spec"}) {
		t.Errorf("Changed %v, want [spec]", d.Changed)
	}
	if d := IntentChange(a, a); len(d.Changed) != 0 {
		t.Errorf("Changed %v, want none", d.Changed)
	}
}

// TC-324-03: a detail over 1 KiB keeps the names only, within the bound, and
// the Recorder takes it.
func TestIntentChange_TC324_03_OverTheBound(t *testing.T) {
	h := newHarness(t, bigCaps)
	big := strings.Repeat("n", 900)
	d := IntentChange(&IntentState{Kind: "firewall_rule", Name: "a"}, &IntentState{Kind: "firewall_rule", Name: big})
	b, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > maxDetail || d.Before != nil || d.After != nil || !slices.Equal(d.Changed, []string{"name"}) {
		t.Fatalf("detail %d bytes %s, want names only within %d", len(b), b, maxDetail)
	}
	h.record(Record{ID: "big", Class: ClassFirewallIntent, Outcome: OutcomeStarted, Capability: "firewall", Detail: d})
	if got := h.col("big", "detail"); strings.Contains(got, "before") || strings.Contains(got, "after") {
		t.Errorf("stored detail %s carries a state", got)
	}
}

// TC-324-04: the class is accepted, its started and outcome are in actions,
// and an unknown class is still refused.
func TestRecorder_TC324_04_FirewallIntentClass(t *testing.T) {
	h := newHarness(t, bigCaps)
	h.record(Record{ID: "s", Class: ClassFirewallIntent, Outcome: OutcomeStarted, Capability: "firewall",
		Detail: IntentChange(nil, &IntentState{Kind: "port_forward", Name: "x"})})
	h.record(Record{ID: "o", Class: ClassFirewallIntent, Outcome: OutcomeSucceeded, Follows: "s"})
	for _, id := range []string{"s", "o"} {
		if c, b := h.col(id, "class"), h.col(id, "budget"); c != "firewall-intent" || b != BudgetActions {
			t.Errorf("%s: class %s budget %s, want firewall-intent in actions", id, c, b)
		}
	}
	err := h.rec.Record(context.Background(), Record{ID: "u", Class: "firewall-intents", Outcome: OutcomeStarted})
	if !errors.Is(err, ErrInvalid) {
		t.Errorf("unknown class: %v, want ErrInvalid", err)
	}
}

// rowIDs is the ids of rows, in order.
func rowIDs(rows []Row) []string {
	out := []string{}
	for _, r := range rows {
		out = append(out, r.ID)
	}
	return out
}

// TC-324-25: Query's target filter, on the all and the narrowed branch
// (F-324-08), newest first and paged within the target.
func TestStore_TC324_25_TargetFilter(t *testing.T) {
	h := newHarness(t, bigCaps)
	for _, r := range []Record{
		{ID: "p1A", TargetKind: "firewall-intent", TargetID: "P", Actor: "A"},
		{ID: "q1A", TargetKind: "firewall-intent", TargetID: "Q", Actor: "A"},
		{ID: "n1A", TargetKind: "node", TargetID: "P", Actor: "A"},
		{ID: "p2B", TargetKind: "firewall-intent", TargetID: "P", Actor: "B"},
		{ID: "p3A", TargetKind: "firewall-intent", TargetID: "P", Actor: "A"},
		{ID: "p4BonA", TargetKind: "firewall-intent", TargetID: "P", Actor: "B", Subject: "A"},
	} {
		r.Class, r.Outcome, r.Capability = ClassFirewallIntent, OutcomeStarted, "firewall"
		h.record(r)
	}
	ctx := context.Background()
	query := func(f Filter, before int64, limit int) []Row {
		t.Helper()
		rows, err := h.st.Query(ctx, f, before, limit)
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}
	p := Filter{All: true, TargetKind: "firewall-intent", TargetID: "P"}
	all := query(p, 0, 50)
	if got, want := rowIDs(all), []string{"p4BonA", "p3A", "p2B", "p1A"}; !slices.Equal(got, want) {
		t.Errorf("all, P: %v, want %v", got, want)
	}
	if got, want := rowIDs(query(p, all[1].Seq, 50)), []string{"p2B", "p1A"}; !slices.Equal(got, want) {
		t.Errorf("all, P, before p3A: %v, want %v", got, want)
	}
	if got, want := rowIDs(query(p, 0, 2)), []string{"p4BonA", "p3A"}; !slices.Equal(got, want) {
		t.Errorf("all, P, limit 2: %v, want %v", got, want)
	}
	a := Filter{Account: "A", TargetKind: "firewall-intent", TargetID: "P"}
	if got, want := rowIDs(query(a, 0, 50)), []string{"p4BonA", "p3A", "p1A"}; !slices.Equal(got, want) {
		t.Errorf("A, P: %v, want %v", got, want)
	}
	if got := query(Filter{All: true, TargetKind: "firewall-intent", TargetID: "none"}, 0, 50); len(got) != 0 {
		t.Errorf("no such target: %v", rowIDs(got))
	}
	if got := query(Filter{All: true}, 0, 50); len(got) != 6 {
		t.Errorf("no target: %d rows, want 6", len(got))
	}
}

// TC-324-26: List keeps AR §6's narrowing and source stripping under a
// target filter.
func TestRecorder_TC324_26_ListUnderAFilter(t *testing.T) {
	h := newHarness(t, bigCaps)
	srcA, srcB := netip.MustParseAddr("192.168.1.20"), netip.MustParseAddr("192.168.1.30")
	for _, r := range []Record{
		{ID: "byA", Actor: "A", Source: srcA},
		{ID: "byB", Actor: "B", Source: srcB},
		{ID: "BonA", Actor: "B", Subject: "A", Source: srcB},
	} {
		r.Class, r.Outcome, r.Capability = ClassFirewallIntent, OutcomeStarted, "firewall"
		r.TargetKind, r.TargetID = "firewall-intent", "P"
		h.record(r)
	}
	q := Query{Limit: 50, TargetKind: "firewall-intent", TargetID: "P"}
	ctx := context.Background()

	own, err := h.rec.List(ctx, Reader{Caps: caps("A", "admin"), Account: "A", Own: true}, q)
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(own); !slices.Equal(got, []string{"BonA", "byA"}) {
		t.Errorf("own A: %v, want [BonA byA]", got)
	}
	for _, e := range own.Records {
		if e.ID == "BonA" && (e.Source != "" || e.SourceClass != "") {
			t.Errorf("the record about A shows B's source: %+v", e)
		}
	}
	none, err := h.rec.List(ctx, Reader{Account: "A"}, q)
	if err != nil || len(none.Records) != 0 {
		t.Errorf("no capability: %v %v, want an empty page", ids(none), err)
	}
	iam, err := h.rec.List(ctx, Reader{Caps: caps("X", "admin"), Account: "X"}, q)
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(iam); !slices.Equal(got, []string{"BonA", "byA", "byB"}) {
		t.Errorf("iam: %v", got)
	}
	for _, e := range iam.Records {
		if e.Source == "" {
			t.Errorf("iam read hides %s's source", e.ID)
		}
	}
}
