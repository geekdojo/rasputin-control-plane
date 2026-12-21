package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"reflect"
	"slices"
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

	n, err := SeedBaselineRules(ctx, s, newService(t, s), noOtherFirewalls, unreadHistory{}, discardLog, "node-fw")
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

	if n, err := SeedBaselineRules(ctx, s, newService(t, s), noOtherFirewalls, unreadHistory{}, discardLog, "node-fw"); err != nil || n != 3 {
		t.Fatalf("first seed: n=%d err=%v", n, err)
	}
	// Second call must create nothing.
	n, err := SeedBaselineRules(ctx, s, newService(t, s), noOtherFirewalls, unreadHistory{}, discardLog, "node-fw")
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

	if _, err := SeedBaselineRules(ctx, s, newService(t, s), noOtherFirewalls, unreadHistory{}, discardLog, "node-fw"); err != nil {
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
	if n, err := SeedBaselineRules(ctx, s, newService(t, s), noOtherFirewalls, unreadHistory{}, discardLog, "node-fw"); err != nil || n != 0 {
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

	if n, err := SeedBaselineRules(ctx, s, newService(t, s), noOtherFirewalls, unreadHistory{}, discardLog, "node-a"); err != nil || n != 3 {
		t.Fatalf("seed node-a: n=%d err=%v", n, err)
	}
	// Firewall re-enrolls under a NEW node-id — must be a no-op, not a re-seed.
	if n, err := SeedBaselineRules(ctx, s, newService(t, s), noOtherFirewalls, unreadHistory{}, discardLog, "node-b"); err != nil || n != 0 {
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
	if n, err := SeedBaselineRules(ctx, s, newService(t, s), noOtherFirewalls, unreadHistory{}, discardLog, "new-fw"); err != nil || n != 0 {
		t.Fatalf("adopt legacy: n=%d err=%v", n, err)
	}
	if intents, _ := s.ListIntents(ctx); len(intents) != 0 {
		t.Fatalf("adoption must not seed: len(intents)=%d", len(intents))
	}
	// Sticky: subsequent calls stay no-ops.
	if n, _ := SeedBaselineRules(ctx, s, newService(t, s), noOtherFirewalls, unreadHistory{}, discardLog, "another"); n != 0 {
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

	if n, err := SeedBaselineRules(ctx, s, svc, noOtherFirewalls, unreadHistory{}, discardLog, "node-fw"); err == nil || n != 0 {
		t.Fatalf("first seed: n=%d err=%v, want 0 and an error", n, err)
	}
	if done, err := s.BaselineSeeded(ctx, baselineSeedKey); err != nil || done {
		t.Fatalf("marker after a failed seed: done=%v err=%v, want unset", done, err)
	}
	if intents, _ := s.ListIntents(ctx); len(intents) != 0 {
		t.Fatalf("%d intents after a refused seed, want 0", len(intents))
	}

	if n, err := SeedBaselineRules(ctx, s, svc, noOtherFirewalls, unreadHistory{}, discardLog, "node-fw"); err != nil || n != 3 {
		t.Fatalf("retry: n=%d err=%v, want 3", n, err)
	}
	if done, err := s.BaselineSeeded(ctx, baselineSeedKey); err != nil || !done {
		t.Fatalf("marker after the retry: done=%v err=%v, want set", done, err)
	}
	intents := wantBaselineOnce(t, s)
	wantHistoryPairs(t, h.all(), intents)

	// A further call (the next start) adds nothing.
	if n, err := SeedBaselineRules(ctx, s, svc, noOtherFirewalls, unreadHistory{}, discardLog, "node-fw"); err != nil || n != 0 {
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

	if n, err := SeedBaselineRules(ctx, s, svc, noOtherFirewalls, unreadHistory{}, discardLog, "node-fw"); err == nil || n != 1 {
		t.Fatalf("partial seed: n=%d err=%v, want 1 and an error", n, err)
	}
	if done, _ := s.BaselineSeeded(ctx, baselineSeedKey); done {
		t.Fatal("marker set after a partial seed")
	}
	if n, err := SeedBaselineRules(ctx, s, svc, noOtherFirewalls, unreadHistory{}, discardLog, "node-fw"); err != nil || n != 2 {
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
	if n, err := SeedBaselineRules(ctx, s, newService(t, s), noOtherFirewalls, unreadHistory{}, discardLog, "node-fw"); err != nil || n != 3 {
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
	if n, err := SeedBaselineRules(ctx, s, failWriter{t}, noOtherFirewalls, unreadHistory{}, discardLog, "node-fw"); err != nil || n != 0 {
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
			n, err := SeedBaselineRules(ctx, s, svc, noOtherFirewalls, unreadHistory{}, discardLog, "node-fw")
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
			n, err := SeedBaselineRules(ctx, s, svc, noOtherFirewalls, unreadHistory{}, discardLog, "node-fw")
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

			if n, err := SeedBaselineRules(ctx, s, svc, noOtherFirewalls, unreadHistory{}, discardLog, "node-fw"); err == nil || n != 1 {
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
			if n, err := SeedBaselineRules(ctx, s, svc, noOtherFirewalls, unreadHistory{}, discardLog, "node-fw"); err != nil || n != 0 {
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

// unreadHistory is a history reader whose every read fails.
type unreadHistory struct{}

func (unreadHistory) Query(context.Context, audit.Filter, int64, int) ([]audit.Row, error) {
	return nil, errors.New("history unavailable")
}

// auditedService is a Service over s whose history goes to a real audit
// Recorder and to the returned capture, with the audit Store behind it as the
// seed's history reader.
func auditedService(t *testing.T, s *Store) (*Service, *captureHistory, *audit.Store) {
	t.Helper()
	ast, err := audit.OpenStore(context.Background(), filepath.Join(t.TempDir(), "audit.db"), time.Now, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ast.Close() })
	rec, err := audit.NewRecorder(audit.RecorderDeps{Store: ast, Now: time.Now, Log: slog.New(slog.DiscardHandler),
		Tailnet: func() []netip.Prefix { return nil }, Caps: audit.DefaultCaps})
	if err != nil {
		t.Fatal(err)
	}
	h := &captureHistory{}
	svc, err := NewService(s, credmactest.Key(t), tee{h, rec})
	if err != nil {
		t.Fatal(err)
	}
	return svc, h, ast
}

// firewalls is an inventory holding the firewall nodes ids.
func firewalls(ids ...string) fakeNodes {
	var nodes []*proto.Node
	for _, id := range ids {
		nodes = append(nodes, &proto.Node{ID: id, Role: proto.RoleFirewall})
	}
	return fakeNodes{nodes: nodes}
}

// putLegacyIntent stores i directly, with no history, as a release older
// than the intent history wrote it.
func putLegacyIntent(t *testing.T, s *Store, i *Intent) {
	t.Helper()
	if err := s.CreateIntent(context.Background(), i); err != nil {
		t.Fatal(err)
	}
}

// legacyBaselineRule is the named baseline rule as an older release's
// operator kept it.
func legacyBaselineRule(t *testing.T, name string) *Intent {
	t.Helper()
	for _, br := range baselineRules {
		if br.name != name {
			continue
		}
		raw, err := json.Marshal(br.spec)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		return &Intent{ID: "old-" + name, Kind: string(proto.IntentFirewallRule), Name: name, Enabled: true, Spec: raw, CreatedAt: now, UpdatedAt: now}
	}
	t.Fatalf("no baseline rule %s", name)
	return nil
}

// legacyDNSForward is a dns_forward intent as an older release's api wrote it.
func legacyDNSForward(t *testing.T) *Intent {
	t.Helper()
	raw, err := json.Marshal(proto.DNSForwardSpec{Zone: "c1.internal", Target: "192.168.1.5"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	return &Intent{ID: "old-dns", Kind: string(proto.IntentDNSForward), Name: dnsForwardName, Enabled: true, Spec: raw, CreatedAt: now, UpdatedAt: now}
}

// wantSeeded asserts the three baseline rules exist once each, enabled, each
// with its started and succeeded history pair in recs, besides the others
// intents, and that the cluster marker is set. It returns every intent.
func wantSeeded(t *testing.T, s *Store, recs []audit.Record, others int) []*Intent {
	t.Helper()
	ctx := context.Background()
	intents, err := s.ListIntents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(intents) != len(baselineRules)+others {
		t.Fatalf("%d intents, want %d", len(intents), len(baselineRules)+others)
	}
	var baseline []*Intent
	ids := map[string]bool{}
	for _, br := range baselineRules {
		var found []*Intent
		for _, in := range intents {
			if in.Kind == string(proto.IntentFirewallRule) && in.Name == br.name {
				found = append(found, in)
			}
		}
		if len(found) != 1 || !found[0].Enabled {
			t.Fatalf("%s: %d found, want one enabled", br.name, len(found))
		}
		baseline = append(baseline, found[0])
		ids[found[0].ID] = true
	}
	var mine []audit.Record
	for _, r := range recs {
		if ids[r.TargetID] {
			mine = append(mine, r)
		}
	}
	wantHistoryPairs(t, mine, baseline)
	if done, err := s.BaselineSeeded(ctx, baselineSeedKey); err != nil || !done {
		t.Fatalf("cluster marker: done=%v err=%v, want set", done, err)
	}
	return intents
}

// wantUntouched asserts the store holds exactly before, unchanged, and that
// the marker table holds exactly keys.
func wantUntouched(t *testing.T, s *Store, before []*Intent, keys ...string) {
	t.Helper()
	after, err := s.ListIntents(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before) {
		t.Fatalf("%d intents -> %d, want unchanged", len(before), len(after))
	}
	for _, b := range before {
		var a *Intent
		for _, in := range after {
			if in.ID == b.ID {
				a = in
			}
		}
		if a == nil || a.Name != b.Name || a.Enabled != b.Enabled || !a.UpdatedAt.Equal(b.UpdatedAt) || string(a.Spec) != string(b.Spec) {
			t.Errorf("intent %s changed: before %+v after %+v", b.ID, b, a)
		}
	}
	if got := markerKeys(t, s); !slices.Equal(got, keys) {
		t.Errorf("marker keys %q, want %q", got, keys)
	}
}

// TC-324-32: a new firewall node registers on a cluster with no marker of any
// kind and no open seed. A cluster that predates the seed, (a) holding
// operator intents with no history or (b) another registered firewall node,
// is adopted: no intent write (failWriter fails the test on one, and every
// history record is made by a Service write, so none is recorded), the
// intents unchanged, and the cluster marker the only marker set. A fresh
// cluster, including one holding intents with history or a dns_forward
// intent, still seeds; a failed history read writes nothing.
func TestSeedBaselineRules_TC324_32_PreSeedClusterNewNodeNoWrites(t *testing.T) {
	ctx := context.Background()
	adopted := map[string]struct {
		setup func(t *testing.T, s *Store)
		nodes fakeNodes
	}{
		"(a) history-less operator intents": {
			setup: func(t *testing.T, s *Store) {
				putLegacyIntent(t, s, makePortForwardIntent(t, "op-1", "operator-forward", true, 8080, 80))
				putLegacyIntent(t, s, legacyBaselineRule(t, "Allow-Ping"))
				putLegacyIntent(t, s, legacyBaselineRule(t, "Allow-IGMP"))
			},
			nodes: firewalls("node-new"),
		},
		"(b) another firewall node is registered": {
			setup: func(*testing.T, *Store) {},
			nodes: firewalls("node-old", "node-new"),
		},
		"upgraded, old firewall removed: a history-less operator rule": {
			setup: func(t *testing.T, s *Store) {
				putLegacyIntent(t, s, legacyDNSForward(t))
				putLegacyIntent(t, s, makePortForwardIntent(t, "op-1", "operator-forward", true, 8080, 80))
			},
			nodes: firewalls("node-new"),
		},
	}
	for name, c := range adopted {
		t.Run(name, func(t *testing.T) {
			s := newStore(t)
			_, _, ast := auditedService(t, s)
			c.setup(t, s)
			before, err := s.ListIntents(ctx)
			if err != nil {
				t.Fatal(err)
			}
			logger, rec := logkittest.New()
			if n, err := SeedBaselineRules(ctx, s, failWriter{t}, c.nodes, ast, logger, "node-new"); err != nil || n != 0 {
				t.Fatalf("registration: n=%d err=%v, want 0", n, err)
			}
			wantUntouched(t, s, before, baselineSeedKey)
			infos := rec.AtLevel(slog.LevelInfo)
			if len(infos) != 1 {
				t.Fatalf("%d info lines, want 1 adoption line: %s", len(infos), rec.Text())
			}
			if id, _ := logkittest.Attr(infos[0], "node_id"); id != "node-new" {
				t.Errorf("adoption line node_id=%q, want node-new", id)
			}
			// Adopted for good: a further registration writes nothing either.
			if n, err := SeedBaselineRules(ctx, s, failWriter{t}, c.nodes, ast, discardLog, "node-newer"); err != nil || n != 0 {
				t.Fatalf("further registration: n=%d err=%v, want 0", n, err)
			}
		})
	}

	seeds := map[string]struct {
		setup  func(t *testing.T, s *Store, svc *Service)
		others int
	}{
		"fresh cluster: inventory lists only the registering node": {
			setup: func(*testing.T, *Store, *Service) {},
		},
		"fresh cluster: the api wrote its dns_forward first": {
			setup: func(t *testing.T, s *Store, svc *Service) {
				if _, err := UpsertDNSForward(ctx, s, svc, Change{Actor: audit.ActorSystem, Ref: "job-1"}, "c1.internal", "192.168.1.5", true); err != nil {
					t.Fatal(err)
				}
			},
			others: 1,
		},
		"fresh cluster: the operator made a rule through the api first": {
			setup: func(t *testing.T, s *Store, svc *Service) {
				if err := svc.CreateIntent(ctx, Change{Actor: "operator"}, makePortForwardIntent(t, "op-1", "operator-forward", true, 8080, 80)); err != nil {
					t.Fatal(err)
				}
			},
			others: 1,
		},
		"upgraded, no firewall ever joined: a history-less dns_forward": {
			setup:  func(t *testing.T, s *Store, _ *Service) { putLegacyIntent(t, s, legacyDNSForward(t)) },
			others: 1,
		},
	}
	for name, c := range seeds {
		t.Run(name, func(t *testing.T) {
			s := newStore(t)
			svc, h, ast := auditedService(t, s)
			c.setup(t, s, svc)
			if n, err := SeedBaselineRules(ctx, s, svc, firewalls("node-new"), ast, discardLog, "node-new"); err != nil || n != 3 {
				t.Fatalf("registration: n=%d err=%v, want 3", n, err)
			}
			wantSeeded(t, s, h.all(), c.others)
		})
	}

	t.Run("history read fails", func(t *testing.T) {
		s := newStore(t)
		putLegacyIntent(t, s, makePortForwardIntent(t, "op-1", "operator-forward", true, 8080, 80))
		before, err := s.ListIntents(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := SeedBaselineRules(ctx, s, failWriter{t}, firewalls("node-new"), unreadHistory{}, discardLog, "node-new"); err == nil || n != 0 {
			t.Fatalf("registration: n=%d err=%v, want 0 and an error", n, err)
		}
		wantUntouched(t, s, before)
	})
}

// TC-324-33: a fresh install. The api writes its start-time DNS forward
// (managed mode, zone and LAN IP known: want is true), then the first
// firewall registers as the OnNodeAdded hook calls the seed. Every baseline
// rule lands, Allow-DHCP-Renew among them, with its history pair.
func TestBaselineSeed_TC324_33_FreshInstallDNSFirst(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	svc, h, ast := auditedService(t, s)
	if changed, err := UpsertDNSForward(ctx, s, svc, Change{Actor: audit.ActorSystem, Ref: "job-dns"}, "c1.internal", "192.168.1.5", true); err != nil || !changed {
		t.Fatalf("dns_forward at start: changed=%v err=%v", changed, err)
	}
	if n, err := SeedBaselineRules(ctx, s, svc, firewalls("fw-1"), ast, discardLog, "fw-1"); err != nil || n != 3 {
		t.Fatalf("first firewall registration: n=%d err=%v, want 3", n, err)
	}
	intents := wantSeeded(t, s, h.all(), 1)
	if renew := findIntent(intents, "Allow-DHCP-Renew"); renew == nil || !renew.Enabled {
		t.Fatal("Allow-DHCP-Renew missing or disabled after a fresh install")
	}
}

// TC-324-34: an upgrade from a release before the intent history, whose
// firewall never joined: the old api wrote its dns_forward with no history.
// The first firewall's registration seeds in full and leaves the forward as
// it was.
func TestBaselineSeed_TC324_34_UpgradeNoFirewallEverJoined(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	svc, h, ast := auditedService(t, s)
	fwd := legacyDNSForward(t)
	putLegacyIntent(t, s, fwd)
	before, err := s.GetIntent(ctx, fwd.ID)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := SeedBaselineRules(ctx, s, svc, firewalls("fw-1"), ast, discardLog, "fw-1"); err != nil || n != 3 {
		t.Fatalf("first firewall registration: n=%d err=%v, want 3", n, err)
	}
	wantSeeded(t, s, h.all(), 1)
	after, err := s.GetIntent(ctx, fwd.ID)
	if err != nil || after == nil {
		t.Fatalf("dns_forward after the seed: %v %v", after, err)
	}
	if string(after.Spec) != string(before.Spec) || !after.UpdatedAt.Equal(before.UpdatedAt) || after.Enabled != before.Enabled {
		t.Errorf("dns_forward changed: before %+v after %+v", before, after)
	}
}

// TC-324-35: an older cluster whose operator deleted Allow-DHCP-Renew and
// Allow-IGMP and kept Allow-Ping and a port forward, all history-less. With
// another firewall in inventory or none (the old one removed), a firewall's
// registration and the start-time retry make no write; the registration sets
// only the cluster marker.
func TestBaselineSeed_TC324_35_OlderClusterOperatorDeletedRules(t *testing.T) {
	ctx := context.Background()
	for name, nodes := range map[string]fakeNodes{
		"another firewall in inventory": firewalls("fw-old", "fw-new"),
		"old firewall removed":          firewalls("fw-new"),
	} {
		t.Run(name, func(t *testing.T) {
			s := newStore(t)
			_, _, ast := auditedService(t, s)
			putLegacyIntent(t, s, makePortForwardIntent(t, "op-1", "operator-forward", true, 8080, 80))
			putLegacyIntent(t, s, legacyBaselineRule(t, "Allow-Ping"))
			before, err := s.ListIntents(ctx)
			if err != nil {
				t.Fatal(err)
			}
			logger, rec := logkittest.New()
			ResumeBaselineSeed(ctx, s, failWriter{t}, nodes, logger, 30*time.Second)
			if w := rec.AtLevel(slog.LevelWarn); len(w) != 0 {
				t.Fatalf("start-time retry warned: %s", rec.Text())
			}
			wantUntouched(t, s, before)
			if n, err := SeedBaselineRules(ctx, s, failWriter{t}, nodes, ast, discardLog, "fw-new"); err != nil || n != 0 {
				t.Fatalf("registration: n=%d err=%v, want 0", n, err)
			}
			wantUntouched(t, s, before, baselineSeedKey)
			ResumeBaselineSeed(ctx, s, failWriter{t}, nodes, logger, 30*time.Second)
			if w := rec.AtLevel(slog.LevelWarn); len(w) != 0 {
				t.Fatalf("start-time retry warned: %s", rec.Text())
			}
			wantUntouched(t, s, before, baselineSeedKey)
		})
	}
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

	if n, err := SeedBaselineRules(ctx, s, svc, noOtherFirewalls, unreadHistory{}, discardLog, "node-fw"); err == nil || n != 0 {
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
	if n, err := SeedBaselineRules(ctx, s, svc, noOtherFirewalls, unreadHistory{}, discardLog, "node-fw"); err != nil || n != 3 {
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
