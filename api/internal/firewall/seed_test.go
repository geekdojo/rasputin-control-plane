package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	"github.com/geekdojo/rasputin-control-plane/api/internal/credmac/credmactest"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// findIntent returns the intent with the given name, or nil.
func findIntent(intents []*Intent, name string) *Intent {
	for _, in := range intents {
		if in.Name == name {
			return in
		}
	}
	return nil
}

func TestSeedBaselineRules_CreatesExactlyThree(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()

	n, err := SeedBaselineRules(ctx, s, newService(t, s), noOtherFirewalls, discardLog, "node-fw")
	if err != nil {
		t.Fatalf("SeedBaselineRules: %v", err)
	}
	if n != 3 {
		t.Fatalf("created = %d, want 3", n)
	}

	intents, err := s.ListIntents(ctx)
	if err != nil {
		t.Fatalf("ListIntents: %v", err)
	}
	if len(intents) != 3 {
		t.Fatalf("len(intents) = %d, want 3", len(intents))
	}

	// Every seeded intent is an enabled firewall_rule (so it shows up in the
	// rules table identically to a user-created rule) and starts NOT applied
	// (pending) — there's no node state written by seeding.
	for _, in := range intents {
		if in.Kind != string(proto.IntentFirewallRule) {
			t.Errorf("%s: kind = %q, want firewall_rule", in.Name, in.Kind)
		}
		if !in.Enabled {
			t.Errorf("%s: should be enabled", in.Name)
		}
	}

	type want struct {
		src      string
		proto    proto.FirewallRuleProto
		destPort string
		target   proto.FirewallRuleTarget
	}
	wants := map[string]want{
		"Allow-DHCP-Renew": {src: "wan", proto: proto.RuleProtoUDP, destPort: "68", target: proto.RuleTargetAccept},
		"Allow-Ping":       {src: "wan", proto: proto.RuleProtoICMP, destPort: "", target: proto.RuleTargetAccept},
		"Allow-IGMP":       {src: "wan", proto: proto.RuleProtoIGMP, destPort: "", target: proto.RuleTargetAccept},
	}
	for name, w := range wants {
		in := findIntent(intents, name)
		if in == nil {
			t.Fatalf("missing seeded rule %q", name)
		}
		var spec proto.FirewallRuleSpec
		if err := json.Unmarshal(in.Spec, &spec); err != nil {
			t.Fatalf("%s: unmarshal spec: %v", name, err)
		}
		if spec.Src != w.src || spec.Proto != w.proto || spec.DestPort != w.destPort || spec.Target != w.target {
			t.Errorf("%s: spec = %+v, want src=%s proto=%s destPort=%q target=%s",
				name, spec, w.src, w.proto, w.destPort, w.target)
		}
	}
}

func TestSeedBaselineRules_IdempotentSecondCallNoOps(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()

	if n, err := SeedBaselineRules(ctx, s, newService(t, s), noOtherFirewalls, discardLog, "node-fw"); err != nil || n != 3 {
		t.Fatalf("first seed: n=%d err=%v", n, err)
	}
	// Second call must create nothing.
	n, err := SeedBaselineRules(ctx, s, newService(t, s), noOtherFirewalls, discardLog, "node-fw")
	if err != nil {
		t.Fatalf("second seed: %v", err)
	}
	if n != 0 {
		t.Fatalf("second seed created = %d, want 0", n)
	}
	intents, err := s.ListIntents(ctx)
	if err != nil {
		t.Fatalf("ListIntents: %v", err)
	}
	if len(intents) != 3 {
		t.Fatalf("len(intents) after re-seed = %d, want 3", len(intents))
	}
}

// The load-bearing guarantee: a baseline rule the operator DELETES must not
// resurrect when the seeding hook fires again, or when rasputin-api's
// start-time retry (ResumeBaselineSeed, which main.go runs at api start) runs
// after the seed completed.
func TestSeedBaselineRules_DeletedRuleStaysDeleted(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()

	if _, err := SeedBaselineRules(ctx, s, newService(t, s), noOtherFirewalls, discardLog, "node-fw"); err != nil {
		t.Fatalf("seed: %v", err)
	}
	intents, _ := s.ListIntents(ctx)
	ping := findIntent(intents, "Allow-Ping")
	if ping == nil {
		t.Fatal("Allow-Ping missing after seed")
	}
	if err := s.DeleteIntent(ctx, ping.ID); err != nil {
		t.Fatalf("DeleteIntent: %v", err)
	}

	// Hook fires again (e.g. inventory row was wiped + node re-registered).
	if n, err := SeedBaselineRules(ctx, s, newService(t, s), noOtherFirewalls, discardLog, "node-fw"); err != nil || n != 0 {
		t.Fatalf("reseed after delete: n=%d err=%v", n, err)
	}
	intents, _ = s.ListIntents(ctx)
	if findIntent(intents, "Allow-Ping") != nil {
		t.Fatal("Allow-Ping resurrected after operator deleted it")
	}
	if len(intents) != 2 {
		t.Fatalf("len(intents) = %d, want 2 (Allow-Ping stays gone)", len(intents))
	}
}

// The baseline is CLUSTER-GLOBAL, not per-node: firewall intents have no
// target_node_id (one firewall per cluster), so re-enrolling the firewall under
// a DIFFERENT node-id (rename / re-provision / a fresh firewall after removal)
// must NOT re-seed and duplicate the baseline. Regression test for the
// 2026-07-02 duplicate-rules bug (per-node guard + global intents = duplicates).
func TestSeedBaselineRules_ClusterGlobalNoDuplicateOnNodeIDChange(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()

	if n, err := SeedBaselineRules(ctx, s, newService(t, s), noOtherFirewalls, discardLog, "node-a"); err != nil || n != 3 {
		t.Fatalf("seed node-a: n=%d err=%v", n, err)
	}
	// Firewall re-enrolls under a NEW node-id — must be a no-op, not a re-seed.
	if n, err := SeedBaselineRules(ctx, s, newService(t, s), noOtherFirewalls, discardLog, "node-b"); err != nil || n != 0 {
		t.Fatalf("re-enroll under node-b should not reseed: n=%d err=%v", n, err)
	}
	intents, _ := s.ListIntents(ctx)
	if len(intents) != 3 {
		t.Fatalf("len(intents) = %d, want 3 (no duplication across node-ids)", len(intents))
	}
}

// Migration: a cluster seeded under the OLD per-node scheme (a per-node marker
// exists, no global marker) is ADOPTED on the next seed call — the global marker
// is set and nothing is re-seeded, so upgrading never duplicates (and never
// resurrects rules the operator may have deleted).
func TestSeedBaselineRules_AdoptsLegacyPerNodeMarker(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()

	// Simulate a pre-fix cluster: a per-node marker exists, no global marker.
	if _, err := s.MarkBaselineSeeded(ctx, "legacy-fw"); err != nil {
		t.Fatalf("seed legacy marker: %v", err)
	}
	// Next firewall registration must adopt (no re-seed), not duplicate.
	if n, err := SeedBaselineRules(ctx, s, newService(t, s), noOtherFirewalls, discardLog, "new-fw"); err != nil || n != 0 {
		t.Fatalf("adopt legacy: n=%d err=%v", n, err)
	}
	if intents, _ := s.ListIntents(ctx); len(intents) != 0 {
		t.Fatalf("adoption must not seed: len(intents)=%d", len(intents))
	}
	// Sticky: subsequent calls stay no-ops.
	if n, _ := SeedBaselineRules(ctx, s, newService(t, s), noOtherFirewalls, discardLog, "another"); n != 0 {
		t.Fatal("should remain a no-op after adoption")
	}
}

func TestMarkBaselineSeeded_CheckAndSet(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()

	first, err := s.MarkBaselineSeeded(ctx, "n1")
	if err != nil {
		t.Fatalf("first mark: %v", err)
	}
	if !first {
		t.Fatal("first MarkBaselineSeeded should return true")
	}
	second, err := s.MarkBaselineSeeded(ctx, "n1")
	if err != nil {
		t.Fatalf("second mark: %v", err)
	}
	if second {
		t.Fatal("second MarkBaselineSeeded should return false (already set)")
	}
}

// Concurrent MarkBaselineSeeded on the same node id: exactly one caller wins.
// The store pins MaxOpenConns(1) + the node_id PRIMARY KEY makes the
// INSERT...ON CONFLICT DO NOTHING the serialization point.
func TestMarkBaselineSeeded_RaceExactlyOneWinner(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()

	const goroutines = 16
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			won, err := s.MarkBaselineSeeded(ctx, "racy-node")
			if err != nil {
				t.Errorf("MarkBaselineSeeded: %v", err)
				return
			}
			if won {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("winners = %d, want exactly 1", wins)
	}
}

func TestCompile_FirewallRuleProtoIGMP(t *testing.T) {
	in := makeRuleIntent(t, "i", "Allow-IGMP", proto.FirewallRuleSpec{
		Src: "wan", Proto: proto.RuleProtoIGMP, Target: proto.RuleTargetAccept,
	})
	state, err := Compile([]*Intent{in}, nil)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	r := state["firewall"].(map[string]any)["rule"].([]map[string]any)[0]
	if r["proto"] != "igmp" {
		t.Errorf("proto = %v, want igmp", r["proto"])
	}
	// The fingerprint is stable across recompiles of the same intent.
	again, err := Compile([]*Intent{in}, nil)
	if err != nil {
		t.Fatalf("Compile (2): %v", err)
	}
	h1, h2 := fingerprintOf(t, state), fingerprintOf(t, again)
	if h1 != h2 {
		t.Errorf("igmp compile hash not stable: %s != %s", h1, h2)
	}
}

// refuseStartedOnce returns a history that refuses the nth started record it is
// given (1-based), once, and keeps every other record.
func refuseStartedOnce(nth int) *captureHistory {
	h := &captureHistory{}
	started, refused := 0, false
	h.refuse = func(r audit.Record) error {
		if r.Outcome != audit.OutcomeStarted || refused {
			return nil
		}
		started++
		if started == nth {
			refused = true
			return errors.New("history unavailable")
		}
		return nil
	}
	return h
}

// seedService is a Service writing its history to h.
func seedService(t *testing.T, s *Store, h *captureHistory) *Service {
	t.Helper()
	svc, err := NewService(s, credmactest.Key(t), h)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return svc
}

// wantBaselineOnce asserts the store holds exactly the three baseline rules,
// each once.
func wantBaselineOnce(t *testing.T, s *Store) []*Intent {
	t.Helper()
	intents, err := s.ListIntents(context.Background())
	if err != nil {
		t.Fatalf("ListIntents: %v", err)
	}
	if len(intents) != len(baselineRules) {
		t.Fatalf("len(intents) = %d, want %d", len(intents), len(baselineRules))
	}
	seen := map[string]int{}
	for _, in := range intents {
		seen[in.Name]++
	}
	for _, br := range baselineRules {
		if seen[br.name] != 1 {
			t.Errorf("%s present %d times, want 1", br.name, seen[br.name])
		}
	}
	return intents
}

// wantHistoryPairs asserts recs is exactly one started and one succeeded
// create record for each intent.
func wantHistoryPairs(t *testing.T, recs []audit.Record, intents []*Intent) {
	t.Helper()
	if len(recs) != 2*len(intents) {
		t.Fatalf("%d records, want %d", len(recs), 2*len(intents))
	}
	for _, in := range intents {
		var started, succeeded int
		for _, r := range recs {
			if r.TargetID != in.ID || r.Action != "firewall.intent.create" {
				continue
			}
			switch r.Outcome {
			case audit.OutcomeStarted:
				started++
			case audit.OutcomeSucceeded:
				succeeded++
			}
		}
		if started != 1 || succeeded != 1 {
			t.Errorf("%s: %d started, %d succeeded, want 1 and 1", in.Name, started, succeeded)
		}
	}
}

// TC-324-27: history refuses once during the first firewall node's
// registration. The seed returns the error and leaves the cluster marker
// unset; the retry (the next registration, or the api's start-time call) lands
// the three baseline rules, each with its history pair, exactly once.
func TestSeedBaselineRules_TC324_27_HistoryRefusedThenRetried(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	h := refuseStartedOnce(1)
	svc := seedService(t, s, h)

	if n, err := SeedBaselineRules(ctx, s, svc, noOtherFirewalls, discardLog, "node-fw"); err == nil || n != 0 {
		t.Fatalf("first seed: n=%d err=%v, want 0 and an error", n, err)
	}
	if done, err := s.BaselineSeeded(ctx, baselineSeedKey); err != nil || done {
		t.Fatalf("marker after a failed seed: done=%v err=%v, want unset", done, err)
	}
	if intents, _ := s.ListIntents(ctx); len(intents) != 0 {
		t.Fatalf("%d intents after a refused seed, want 0", len(intents))
	}

	if n, err := SeedBaselineRules(ctx, s, svc, noOtherFirewalls, discardLog, "node-fw"); err != nil || n != 3 {
		t.Fatalf("retry: n=%d err=%v, want 3", n, err)
	}
	if done, err := s.BaselineSeeded(ctx, baselineSeedKey); err != nil || !done {
		t.Fatalf("marker after the retry: done=%v err=%v, want set", done, err)
	}
	intents := wantBaselineOnce(t, s)
	wantHistoryPairs(t, h.all(), intents)

	// A further call (the next start) adds nothing.
	if n, err := SeedBaselineRules(ctx, s, svc, noOtherFirewalls, discardLog, "node-fw"); err != nil || n != 0 {
		t.Fatalf("third call: n=%d err=%v, want 0", n, err)
	}
	wantBaselineOnce(t, s)
	if n := len(h.all()); n != 6 {
		t.Errorf("%d records after the third call, want 6", n)
	}
}

// A retry after a partial seed (one rule created, then a refused history
// write) creates the missing rules only: still exactly three, no duplicates.
func TestSeedBaselineRules_RetryAfterPartialSeedNoDuplicates(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	h := refuseStartedOnce(2)
	svc := seedService(t, s, h)

	if n, err := SeedBaselineRules(ctx, s, svc, noOtherFirewalls, discardLog, "node-fw"); err == nil || n != 1 {
		t.Fatalf("partial seed: n=%d err=%v, want 1 and an error", n, err)
	}
	if done, _ := s.BaselineSeeded(ctx, baselineSeedKey); done {
		t.Fatal("marker set after a partial seed")
	}
	if n, err := SeedBaselineRules(ctx, s, svc, noOtherFirewalls, discardLog, "node-fw"); err != nil || n != 2 {
		t.Fatalf("retry: n=%d err=%v, want 2", n, err)
	}
	intents := wantBaselineOnce(t, s)
	wantHistoryPairs(t, h.all(), intents)
}

// failWriter fails the test on any intent write.
type failWriter struct{ t *testing.T }

func (f failWriter) CreateIntent(context.Context, Change, *Intent) error {
	f.t.Error("CreateIntent called on a seeded cluster")
	return nil
}

func (f failWriter) CreateIntentMarked(context.Context, Change, *Intent, string) error {
	f.t.Error("CreateIntentMarked called on a seeded cluster")
	return nil
}

func (f failWriter) UpdateIntent(context.Context, Change, *Intent) error {
	f.t.Error("UpdateIntent called on a seeded cluster")
	return nil
}

func (f failWriter) DeleteIntent(context.Context, Change, string) (*Intent, error) {
	f.t.Error("DeleteIntent called on a seeded cluster")
	return nil, nil
}

// An already fully seeded cluster gets no writes at all: no intent write (so
// no history record) and no new marker row.
func TestSeedBaselineRules_SeededClusterNoWrites(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	if n, err := SeedBaselineRules(ctx, s, newService(t, s), noOtherFirewalls, discardLog, "node-fw"); err != nil || n != 3 {
		t.Fatalf("seed: n=%d err=%v", n, err)
	}
	markers := func() int {
		var n int
		if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM firewall_baseline_seeded`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := markers()
	if n, err := SeedBaselineRules(ctx, s, failWriter{t}, noOtherFirewalls, discardLog, "node-fw"); err != nil || n != 0 {
		t.Fatalf("seeded-cluster call: n=%d err=%v, want 0", n, err)
	}
	if after := markers(); after != before {
		t.Errorf("marker rows %d -> %d, want unchanged", before, after)
	}
	wantBaselineOnce(t, s)
}

// Two (here sixteen) concurrent seeds create the rules exactly once.
func TestSeedBaselineRules_ConcurrentSeedsExactlyThree(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	h := &captureHistory{}
	svc := seedService(t, s, h)

	const goroutines = 16
	var wg sync.WaitGroup
	var mu sync.Mutex
	total := 0
	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			n, err := SeedBaselineRules(ctx, s, svc, noOtherFirewalls, discardLog, "node-fw")
			if err != nil {
				t.Errorf("SeedBaselineRules: %v", err)
				return
			}
			mu.Lock()
			total += n
			mu.Unlock()
		}()
	}
	wg.Wait()
	if total != 3 {
		t.Fatalf("created %d in total, want 3", total)
	}
	intents := wantBaselineOnce(t, s)
	wantHistoryPairs(t, h.all(), intents)
}

// TC-324-29: a seed creates Allow-DHCP-Renew, then fails on Allow-Ping and
// leaves the seed open. The operator deletes Allow-DHCP-Renew. The retry, by a
// registration and by the start-time retry, never re-creates it: Allow-Ping and
// Allow-IGMP land once each with their history pairs and the seed is done.
func TestSeedBaselineRules_TC324_29_DeletedAfterPartialSeedStaysDeleted(t *testing.T) {
	retries := map[string]func(ctx context.Context, s *Store, svc *Service) error{
		"registration": func(ctx context.Context, s *Store, svc *Service) error {
			n, err := SeedBaselineRules(ctx, s, svc, noOtherFirewalls, discardLog, "node-fw")
			if err == nil && n != 2 {
				t.Errorf("registration retry created %d, want 2", n)
			}
			return err
		},
		"start-time retry": func(ctx context.Context, s *Store, svc *Service) error {
			logger, rec := logkittest.New()
			ResumeBaselineSeed(ctx, s, svc, fakeNodes{nodes: []*proto.Node{{ID: "node-fw", Role: proto.RoleFirewall}}}, logger, 30*time.Second)
			if w := rec.AtLevel(slog.LevelWarn); len(w) != 0 {
				return fmt.Errorf("start-time retry warned: %s", rec.Text())
			}
			return nil
		},
	}
	for name, retry := range retries {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			s := newStore(t)
			h := refuseStartedOnce(2)
			svc := seedService(t, s, h)

			if n, err := SeedBaselineRules(ctx, s, svc, noOtherFirewalls, discardLog, "node-fw"); err == nil || n != 1 {
				t.Fatalf("partial seed: n=%d err=%v, want 1 and an error", n, err)
			}
			intents, _ := s.ListIntents(ctx)
			renew := findIntent(intents, "Allow-DHCP-Renew")
			if len(intents) != 1 || renew == nil {
				t.Fatalf("after the partial seed: %d intents, Allow-DHCP-Renew=%v", len(intents), renew != nil)
			}
			if err := s.DeleteIntent(ctx, renew.ID); err != nil {
				t.Fatalf("operator delete: %v", err)
			}

			if err := retry(ctx, s, svc); err != nil {
				t.Fatalf("retry: %v", err)
			}
			intents, _ = s.ListIntents(ctx)
			if findIntent(intents, "Allow-DHCP-Renew") != nil {
				t.Fatal("Allow-DHCP-Renew re-created after the operator deleted it")
			}
			if len(intents) != 2 || findIntent(intents, "Allow-Ping") == nil || findIntent(intents, "Allow-IGMP") == nil {
				t.Fatalf("after the retry: %d intents, want Allow-Ping and Allow-IGMP once each", len(intents))
			}
			// History: the first seed's pair for the deleted rule, plus one pair
			// for each rule the retry created.
			var retried []audit.Record
			for _, r := range h.all() {
				if r.TargetID != renew.ID {
					retried = append(retried, r)
				}
			}
			wantHistoryPairs(t, retried, intents)
			if done, err := s.BaselineSeeded(ctx, baselineSeedKey); err != nil || !done {
				t.Fatalf("marker after the retry: done=%v err=%v, want set", done, err)
			}
			// A further registration adds nothing.
			if n, err := SeedBaselineRules(ctx, s, svc, noOtherFirewalls, discardLog, "node-fw"); err != nil || n != 0 {
				t.Fatalf("further seed: n=%d err=%v, want 0", n, err)
			}
		})
	}
}

// The seed's own progress markers (the open marker and the per-rule created
// markers) share the marker table with legacy per-node markers; the legacy
// check must not read them as legacy.
func TestHasLegacyBaselineMarkers_IgnoresProgressMarkers(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	for _, k := range []string{baselineSeedKey, baselineOpenKey, baselineCreatedKey("Allow-Ping")} {
		if _, err := s.MarkBaselineSeeded(ctx, k); err != nil {
			t.Fatal(err)
		}
	}
	if legacy, err := s.HasLegacyBaselineMarkers(ctx, baselineSeedKey); err != nil || legacy {
		t.Fatalf("progress markers only: legacy=%v err=%v, want false", legacy, err)
	}
	if _, err := s.MarkBaselineSeeded(ctx, "legacy-fw"); err != nil {
		t.Fatal(err)
	}
	if legacy, err := s.HasLegacyBaselineMarkers(ctx, baselineSeedKey); err != nil || !legacy {
		t.Fatalf("with a per-node marker: legacy=%v err=%v, want true", legacy, err)
	}
}

// noOtherFirewalls is an inventory with no firewall node registered, and
// discardLog drops the seed's log lines.
var (
	noOtherFirewalls = fakeNodes{}
	discardLog       = slog.New(slog.DiscardHandler)
)

// markerKeys is every key in the baseline marker table.
func markerKeys(t *testing.T, s *Store) []string {
	t.Helper()
	rows, err := s.db.QueryContext(context.Background(), `SELECT node_id FROM firewall_baseline_seeded ORDER BY node_id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var keys []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return keys
}

// TC-324-32: a new firewall node registers on a cluster whose firewall
// registered before the seed existed (no marker of any kind). The cluster
// holds (a) firewall intents, among them an operator rule, with one baseline
// rule deleted, or (b) another registered firewall node. The registration
// adopts the cluster: no intent write (failWriter fails the test on one, and
// every history record is made by a Service write, so none is recorded), the
// intents unchanged, and the cluster marker the only marker set. A fresh
// cluster, whose inventory lists only the registering node, still seeds.
func TestSeedBaselineRules_TC324_32_PreSeedClusterNewNodeNoWrites(t *testing.T) {
	ctx := context.Background()
	fw := func(ids ...string) fakeNodes {
		var nodes []*proto.Node
		for _, id := range ids {
			nodes = append(nodes, &proto.Node{ID: id, Role: proto.RoleFirewall})
		}
		return fakeNodes{nodes: nodes}
	}
	cases := map[string]struct {
		setup func(t *testing.T, s *Store)
		nodes fakeNodes
	}{
		"(a) firewall intents exist": {
			setup: func(t *testing.T, s *Store) {
				if err := s.CreateIntent(ctx, makePortForwardIntent(t, "op-1", "operator-forward", true, 8080, 80)); err != nil {
					t.Fatal(err)
				}
				// The pre-seed firewall's operator kept Allow-Ping and
				// Allow-IGMP and deleted Allow-DHCP-Renew.
				for _, br := range baselineRules {
					if br.name == "Allow-DHCP-Renew" {
						continue
					}
					raw, err := json.Marshal(br.spec)
					if err != nil {
						t.Fatal(err)
					}
					now := time.Now().UTC()
					in := &Intent{ID: "op-" + br.name, Kind: string(proto.IntentFirewallRule), Name: br.name, Enabled: true, Spec: raw, CreatedAt: now, UpdatedAt: now}
					if err := s.CreateIntent(ctx, in); err != nil {
						t.Fatal(err)
					}
				}
			},
			nodes: fw("node-new"),
		},
		"(b) another firewall node is registered": {
			setup: func(*testing.T, *Store) {},
			nodes: fw("node-old", "node-new"),
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			s := newStore(t)
			c.setup(t, s)
			before, err := s.ListIntents(ctx)
			if err != nil {
				t.Fatal(err)
			}
			logger, rec := logkittest.New()
			if n, err := SeedBaselineRules(ctx, s, failWriter{t}, c.nodes, logger, "node-new"); err != nil || n != 0 {
				t.Fatalf("registration: n=%d err=%v, want 0", n, err)
			}
			after, err := s.ListIntents(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if len(after) != len(before) {
				t.Fatalf("%d intents -> %d, want unchanged", len(before), len(after))
			}
			for _, b := range before {
				a := findIntent(after, b.Name)
				if a == nil || a.ID != b.ID || !a.UpdatedAt.Equal(b.UpdatedAt) || string(a.Spec) != string(b.Spec) {
					t.Errorf("%s changed: before %+v after %+v", b.Name, b, a)
				}
			}
			if findIntent(after, "Allow-DHCP-Renew") != nil {
				t.Error("Allow-DHCP-Renew created on a pre-seed cluster")
			}
			if keys := markerKeys(t, s); len(keys) != 1 || keys[0] != baselineSeedKey {
				t.Errorf("marker keys %q, want only %q", keys, baselineSeedKey)
			}
			infos := rec.AtLevel(slog.LevelInfo)
			if len(infos) != 1 {
				t.Fatalf("%d info lines, want 1 adoption line: %s", len(infos), rec.Text())
			}
			if id, _ := logkittest.Attr(infos[0], "node_id"); id != "node-new" {
				t.Errorf("adoption line node_id=%q, want node-new", id)
			}
			// Adopted for good: a further registration writes nothing either.
			if n, err := SeedBaselineRules(ctx, s, failWriter{t}, c.nodes, discardLog, "node-newer"); err != nil || n != 0 {
				t.Fatalf("further registration: n=%d err=%v, want 0", n, err)
			}
		})
	}
	t.Run("fresh cluster: inventory lists only the registering node", func(t *testing.T) {
		s := newStore(t)
		h := &captureHistory{}
		if n, err := SeedBaselineRules(ctx, s, seedService(t, s, h), fw("node-new"), discardLog, "node-new"); err != nil || n != 3 {
			t.Fatalf("fresh registration: n=%d err=%v, want 3", n, err)
		}
		wantHistoryPairs(t, h.all(), wantBaselineOnce(t, s))
	})
}

// TC-324-31 (F-324-20): a baseline rule and its created marker are written
// in one transaction. A trigger on the temp store makes every created-marker
// insert fail: the seed returns the error, neither the rule nor its marker
// exists, and the create's history is a started record with a failed outcome.
// With the trigger gone the retry creates every rule with its marker, and
// each rule's history pair is the pair Service.CreateIntent records for the
// same intent.
func TestSeedBaselineRules_TC324_31_RuleAndCreatedMarkerOneTransaction(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	if _, err := s.db.ExecContext(ctx, `
        CREATE TRIGGER fail_created_marker BEFORE INSERT ON firewall_baseline_seeded
        WHEN NEW.node_id LIKE '_cluster_baseline_created:%'
        BEGIN SELECT RAISE(ABORT, 'created marker refused'); END`); err != nil {
		t.Fatal(err)
	}
	h := &captureHistory{}
	svc := seedService(t, s, h)

	if n, err := SeedBaselineRules(ctx, s, svc, noOtherFirewalls, discardLog, "node-fw"); err == nil || n != 0 {
		t.Fatalf("seed with the marker refused: n=%d err=%v, want 0 and an error", n, err)
	}
	if intents, err := s.ListIntents(ctx); err != nil || len(intents) != 0 {
		t.Fatalf("after the refused marker: %d intents (err %v), want none", len(intents), err)
	}
	for _, br := range baselineRules {
		if set, err := s.BaselineSeeded(ctx, baselineCreatedKey(br.name)); err != nil || set {
			t.Errorf("%s created marker set=%v err=%v, want unset", br.name, set, err)
		}
	}
	recs := h.all()
	if len(recs) != 2 {
		t.Fatalf("%d history records, want a started and its outcome", len(recs))
	}
	started, outcome := recs[0], recs[1]
	if started.Outcome != audit.OutcomeStarted || started.Action != "firewall.intent.create" || started.Actor != audit.ActorSystem {
		t.Errorf("started record %+v", started)
	}
	if outcome.Outcome != audit.OutcomeFailed || outcome.Follows != started.ID || outcome.TargetID != started.TargetID {
		t.Errorf("outcome record %+v, want failed, following %s", outcome, started.ID)
	}

	if _, err := s.db.ExecContext(ctx, `DROP TRIGGER fail_created_marker`); err != nil {
		t.Fatal(err)
	}
	h.recs = nil
	if n, err := SeedBaselineRules(ctx, s, svc, noOtherFirewalls, discardLog, "node-fw"); err != nil || n != 3 {
		t.Fatalf("retry: n=%d err=%v, want 3", n, err)
	}
	intents := wantBaselineOnce(t, s)
	wantHistoryPairs(t, h.all(), intents)
	created := 0
	for _, k := range markerKeys(t, s) {
		if len(k) > len(baselineCreatedKey("")) && k[:len(baselineCreatedKey(""))] == baselineCreatedKey("") {
			created++
			if findIntent(intents, k[len(baselineCreatedKey("")):]) == nil {
				t.Errorf("marker %s has no rule", k)
			}
		}
	}
	if created != len(intents) {
		t.Errorf("%d created markers for %d rules", created, len(intents))
	}
	for _, in := range intents {
		if set, err := s.BaselineSeeded(ctx, baselineCreatedKey(in.Name)); err != nil || !set {
			t.Errorf("%s has no created marker (err %v)", in.Name, err)
		}
	}

	// The same intents, created by an ordinary CreateIntent on another store,
	// record exactly the seed's pairs.
	ordinary := &captureHistory{}
	other := newStore(t)
	osvc := seedService(t, other, ordinary)
	for _, in := range intents {
		cp := &Intent{ID: in.ID, Kind: in.Kind, Name: in.Name, Enabled: in.Enabled, Spec: in.Spec, CreatedAt: in.CreatedAt, UpdatedAt: in.UpdatedAt}
		if err := osvc.CreateIntent(ctx, Change{Actor: audit.ActorSystem}, cp); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range ordinary.all() {
		found := false
		for _, got := range h.all() {
			if got.ID == want.ID {
				found = true
				if !reflect.DeepEqual(got, want) {
					t.Errorf("seeded record %s:\n got  %+v\n want %+v", want.ID, got, want)
				}
			}
		}
		if !found {
			t.Errorf("seed recorded no %s", want.ID)
		}
	}
	if len(ordinary.all()) != len(h.all()) {
		t.Errorf("seed recorded %d, ordinary creates %d", len(h.all()), len(ordinary.all()))
	}
}
