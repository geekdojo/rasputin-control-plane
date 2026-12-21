package firewall

import (
	"bytes"
	"context"
	"errors"
	"log"
	"log/slog"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// fakeNodes is a FirewallNodeLister returning nodes, or err. With block set it
// waits for the context to end and returns its error.
type fakeNodes struct {
	nodes []*proto.Node
	err   error
	block bool
}

func (f fakeNodes) ListByRole(ctx context.Context, role proto.NodeRole) ([]*proto.Node, error) {
	if f.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if role != proto.RoleFirewall {
		return nil, errors.New("asked for a role other than firewall")
	}
	return f.nodes, f.err
}

var oneFirewall = fakeNodes{nodes: []*proto.Node{{ID: "node-fw", Role: proto.RoleFirewall}}}

// stdLog captures the standard log package's output for the rest of the test.
func stdLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev, flags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev); log.SetFlags(flags) })
	return &buf
}

func markerCount(t *testing.T, s *Store) int {
	t.Helper()
	var n int
	if err := s.db.QueryRowContext(context.Background(), `SELECT count(*) FROM firewall_baseline_seeded`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TC-324-28: a cluster whose firewall registered before the seed existed has
// no baseline marker of any kind, an operator-made rule, and no
// Allow-DHCP-Renew (the operator deleted it). The start-time retry writes
// nothing: no intent write (failWriter fails the test on one, so no history
// record either) and no marker.
func TestResumeBaselineSeed_TC324_28_PreSeedClusterUntouched(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	for _, in := range []*Intent{
		makeRuleIntent(t, "op-1", "Operator-SSH", proto.FirewallRuleSpec{Src: "wan", Proto: proto.RuleProtoTCP, DestPort: "22", Target: proto.RuleTargetAccept}),
		makeRuleIntent(t, "op-2", "Allow-Ping", proto.FirewallRuleSpec{Src: "wan", Proto: proto.RuleProtoICMP, Target: proto.RuleTargetAccept}),
		makeRuleIntent(t, "op-3", "Allow-IGMP", proto.FirewallRuleSpec{Src: "wan", Proto: proto.RuleProtoIGMP, Target: proto.RuleTargetAccept}),
	} {
		if err := s.CreateIntent(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	before, _ := s.ListIntents(ctx)
	logger, rec := logkittest.New()

	ResumeBaselineSeed(ctx, s, failWriter{t}, oneFirewall, logger, 30*time.Second)

	after, _ := s.ListIntents(ctx)
	if len(after) != len(before) {
		t.Fatalf("%d intents -> %d, want unchanged", len(before), len(after))
	}
	for _, b := range before {
		a := findIntent(after, b.Name)
		if a == nil || a.ID != b.ID || !a.UpdatedAt.Equal(b.UpdatedAt) || string(a.Spec) != string(b.Spec) {
			t.Errorf("%s changed: before %+v, after %+v", b.Name, b, a)
		}
	}
	if findIntent(after, "Allow-DHCP-Renew") != nil {
		t.Error("Allow-DHCP-Renew created on a pre-seed cluster")
	}
	if n := markerCount(t, s); n != 0 {
		t.Errorf("%d marker rows, want 0", n)
	}
	if w := rec.AtLevel(slog.LevelWarn); len(w) != 0 {
		t.Errorf("warnings on a pre-seed cluster: %s", rec.Text())
	}
}

// TC-324-30: the start-time retry is a function a test can call. A seed that
// fails logs one warning-level structured entry with the node id and the error
// through the injected logger and nothing through the standard log package; a
// node list that never answers is cut off at the bound; and an open seed with a
// working history is finished.
func TestResumeBaselineSeed_TC324_30_LogsThroughLoggerAndFinishes(t *testing.T) {
	ctx := context.Background()

	t.Run("failing seed warns through the logger", func(t *testing.T) {
		s := newStore(t)
		h := &captureHistory{refuse: func(audit.Record) error { return errors.New("history unavailable") }}
		svc := seedService(t, s, h)
		if _, err := SeedBaselineRules(ctx, s, svc, noOtherFirewalls, unreadHistory{}, discardLog, "node-fw"); err == nil {
			t.Fatal("opening seed: want an error")
		}
		std := stdLog(t)
		logger, rec := logkittest.New()

		ResumeBaselineSeed(ctx, s, svc, oneFirewall, logger, 30*time.Second)

		warns := rec.AtLevel(slog.LevelWarn)
		if len(warns) != 1 {
			t.Fatalf("%d warnings, want 1: %s", len(warns), rec.Text())
		}
		if id, ok := logkittest.Attr(warns[0], "node_id"); !ok || id != "node-fw" {
			t.Errorf("node_id = %q (present %v), want node-fw", id, ok)
		}
		if e, ok := logkittest.Attr(warns[0], "err"); !ok || e == "" {
			t.Errorf("err field missing: %s", rec.Text())
		}
		if std.Len() != 0 {
			t.Errorf("standard log output: %q", std.String())
		}
		if done, _ := s.BaselineSeeded(ctx, baselineSeedKey); done {
			t.Error("marker set after a failed retry")
		}
	})

	t.Run("bounded", func(t *testing.T) {
		s := newStore(t)
		logger, rec := logkittest.New()
		start := time.Now()
		ResumeBaselineSeed(ctx, s, failWriter{t}, fakeNodes{block: true}, logger, 50*time.Millisecond)
		if el := time.Since(start); el > 5*time.Second {
			t.Fatalf("returned after %v, want about the 50ms bound", el)
		}
		warns := rec.AtLevel(slog.LevelWarn)
		if len(warns) != 1 {
			t.Fatalf("%d warnings, want 1: %s", len(warns), rec.Text())
		}
		if e, _ := logkittest.Attr(warns[0], "err"); e != context.DeadlineExceeded.Error() {
			t.Errorf("err = %q, want %q", e, context.DeadlineExceeded.Error())
		}
	})

	t.Run("open seed finished", func(t *testing.T) {
		s := newStore(t)
		h := refuseStartedOnce(1)
		svc := seedService(t, s, h)
		if n, err := SeedBaselineRules(ctx, s, svc, noOtherFirewalls, unreadHistory{}, discardLog, "node-fw"); err == nil || n != 0 {
			t.Fatalf("opening seed: n=%d err=%v, want 0 and an error", n, err)
		}
		logger, rec := logkittest.New()

		ResumeBaselineSeed(ctx, s, svc, oneFirewall, logger, 30*time.Second)

		if w := rec.AtLevel(slog.LevelWarn); len(w) != 0 {
			t.Fatalf("warnings: %s", rec.Text())
		}
		if done, err := s.BaselineSeeded(ctx, baselineSeedKey); err != nil || !done {
			t.Fatalf("marker: done=%v err=%v, want set", done, err)
		}
		intents := wantBaselineOnce(t, s)
		wantHistoryPairs(t, h.all(), intents)
	})
}
