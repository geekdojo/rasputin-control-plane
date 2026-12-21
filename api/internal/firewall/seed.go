package firewall

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"log/slog"
	"sync"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/oklog/ulid/v2"
)

// baselineRule is the static description of one stock-equivalent firewall rule
// we seed when a firewall node first registers.
type baselineRule struct {
	name string
	spec proto.FirewallRuleSpec
}

// baselineRules is the IPv4 stock-equivalent input ruleset OpenWrt ships by
// default. The real UCI backend applies firewall rules by delete-and-recreate,
// which wipes the stock input rules on the first apply — so we re-materialize
// the load-bearing IPv4 ones as real, operator-visible, deletable intents
// ("honest about what's running"). They are created disabled-less (enabled) and
// pending; the operator (or the first apply) pushes them.
//
// IPv6 stock rules (Allow-DHCPv6, Allow-MLD, Allow-ICMPv6-Input/Forward) are
// deliberately OMITTED here: v1 is IPv4-only (decision #9, backlog W-1).
// They ride W-1 (IPv6 WAN support) and are tracked there, not silently missing.
var baselineRules = []baselineRule{
	{
		// CRITICAL: without this the WAN DHCP lease can fail to renew at
		// rebind (delayed, intermittent loss of WAN).
		name: "Allow-DHCP-Renew",
		spec: proto.FirewallRuleSpec{
			Src:      "wan",
			Proto:    proto.RuleProtoUDP,
			DestPort: "68",
			Target:   proto.RuleTargetAccept,
		},
	},
	{
		// Stock filters to echo-request via icmp_type; our schema has no
		// icmp_type field, so this accepts all ICMP from wan — acceptable and
		// arguably friendlier. No icmp_type plumbing added on purpose.
		name: "Allow-Ping",
		spec: proto.FirewallRuleSpec{
			Src:    "wan",
			Proto:  proto.RuleProtoICMP,
			Target: proto.RuleTargetAccept,
		},
	},
	{
		// Multicast / IPTV group management.
		name: "Allow-IGMP",
		spec: proto.FirewallRuleSpec{
			Src:    "wan",
			Proto:  proto.RuleProtoIGMP,
			Target: proto.RuleTargetAccept,
		},
	},
}

// baselineSeedKey is the CLUSTER-GLOBAL marker id under which the baseline is
// seeded at most once, ever. Firewall intents are global (one firewall per
// cluster — the table has no target_node_id), so the guard must be global too.
// Keying it on the node-id (the pre-2026-07-02 behaviour) re-seeded the baseline
// every time the firewall re-enrolled under a NEW node-id (rename / re-provision
// / a fresh firewall after the old one was removed), stacking duplicate rules —
// the bug this fixes. The key can't collide with a real node-id (node-ids never
// contain a leading underscore + parens shape below).
const baselineSeedKey = "_cluster_baseline_"

// The seed's progress markers share firewall_baseline_seeded with the cluster
// marker, under keys that begin with baselineSeedKey (so the legacy per-node
// check, which ignores that prefix, never reads them as a legacy marker).
//
// baselineOpenKey records that a registration started the seed. It is written
// before the seed's first rule, and the start-time retry acts only when it is
// set and the cluster marker is not: a cluster that never started a seed (its
// firewall registered before the seed existed) gets no writes from the retry.
const baselineOpenKey = baselineSeedKey + "open"

// baselineCreatedKey records that a seed attempt created the named baseline
// rule. A rule so marked is never created again, so a rule the operator deleted
// after a partial seed stays deleted when the seed is retried.
func baselineCreatedKey(name string) string { return baselineSeedKey + "created:" + name }

// seedMu serializes SeedBaselineRules within the process. The seed is a
// read-check-create-mark sequence over two tables, so the marker's own
// INSERT ... ON CONFLICT no longer makes it atomic: without the lock, two
// firewall registrations (or a registration and the start-time retry) could
// both find the rules missing and both create them. The lock holds because
// every seed runs in the one rasputin-api process, the only writer of its
// SQLite database, and every seed goes through this function.
var seedMu sync.Mutex

// SeedBaselineRules creates the stock-equivalent baseline firewall_rule intents
// exactly ONCE per cluster, ever. Safe to call on every firewall
// first-registration hook fire and on every api start (tolerant of double-fire,
// DB-reattach and node-id change).
//
// The cluster-global marker is set only AFTER every baseline rule and its
// history are written. A failed write returns the error and leaves the marker
// unset, so the next call (the next firewall registration, or the start-time
// retry) finishes the seed. A rule already present by kind and name is skipped,
// so a retry after a partial seed creates no duplicates, and a rule an earlier
// attempt created is never created again (baselineCreatedKey), so one the
// operator deleted in between stays deleted. Once the marker is set
// the call is a read-only no-op, so a baseline rule the operator later DELETES
// does not resurrect: the marker is never cleared.
//
// A registration on a cluster that predates the seed adopts it: when no seed
// was ever opened (no cluster marker, no open marker) and the cluster already
// holds an intent of an operator kind (not in systemIntentKinds) with no
// firewall-intent history in history (one an older release wrote, since every
// write here records its history), or a firewall
// node other than nodeID is registered in nodes, the cluster marker is set and
// nothing else is written, so a baseline rule the operator deleted before the
// seed existed is never created. The adoption is logged through logger at info
// level. A history read that fails returns the error and writes nothing, so
// the next registration checks again.
//
// nodeID is the registering node; besides the pre-seed check above it is used
// only for logging (the guard is cluster-global, not per-node).
//
// The seeded intents go through the normal CreateIntent path: enabled=true,
// kind=firewall_rule, so they appear in GET /api/firewall/intents and the rules
// table identically to user-created rules, starting as pending (NOT applied —
// the seeding hook never auto-applies; staying consistent with the explicit
// apply model is the honest UX).
//
// Returns the number of intents created (0 when already seeded). Errors are
// returned to the caller, which logs them — a seeding failure must never break
// node registration or api start.
func SeedBaselineRules(ctx context.Context, store *Store, w IntentWriter, nodes FirewallNodeLister, history IntentHistoryReader, logger *slog.Logger, nodeID string) (int, error) {
	return seedBaseline(ctx, store, w, nodes, history, logger, nodeID, false)
}

// seedBaseline is SeedBaselineRules. With resumeOnly set it finishes only a
// seed that a registration opened (baselineOpenKey set, cluster marker unset)
// and writes nothing otherwise; it never reads history, which may be nil.
func seedBaseline(ctx context.Context, store *Store, w IntentWriter, nodes FirewallNodeLister, history IntentHistoryReader, logger *slog.Logger, nodeID string, resumeOnly bool) (int, error) {
	seedMu.Lock()
	defer seedMu.Unlock()

	done, err := store.BaselineSeeded(ctx, baselineSeedKey)
	if err != nil {
		return 0, fmt.Errorf("baseline marker: %w", err)
	}
	if done {
		return 0, nil // cluster already seeded — never reseed.
	}
	if resumeOnly {
		open, err := store.BaselineSeeded(ctx, baselineOpenKey)
		if err != nil {
			return 0, fmt.Errorf("baseline open marker: %w", err)
		}
		if !open {
			return 0, nil // no registration started a seed: leave the cluster as it is.
		}
	}
	// A cluster seeded under the OLD per-node scheme already HAS the baseline
	// (possibly edited). Adopt it: set the global marker, seed nothing, so
	// upgrading never duplicates the baseline.
	if legacy, err := store.HasLegacyBaselineMarkers(ctx, baselineSeedKey); err != nil {
		return 0, fmt.Errorf("baseline legacy check: %w", err)
	} else if legacy {
		if _, err := store.MarkBaselineSeeded(ctx, baselineSeedKey); err != nil {
			return 0, fmt.Errorf("baseline marker: %w", err)
		}
		log.Printf("firewall: baseline already seeded under the legacy per-node scheme; adopting, not reseeding (trigger node %s)", nodeID)
		return 0, nil
	}

	if !resumeOnly {
		pre, why, err := preSeedCluster(ctx, store, nodes, history, nodeID)
		if err != nil {
			return 0, err
		}
		if pre {
			if _, err := store.MarkBaselineSeeded(ctx, baselineSeedKey); err != nil {
				return 0, fmt.Errorf("baseline marker: %w", err)
			}
			logger.InfoContext(ctx, "baseline firewall rules not seeded: the cluster predates the seed; adopted it", "node_id", nodeID, "reason", why)
			return 0, nil
		}
	}

	if _, err := store.MarkBaselineSeeded(ctx, baselineOpenKey); err != nil {
		return 0, fmt.Errorf("baseline open marker: %w", err)
	}

	existing, err := store.ListIntents(ctx)
	if err != nil {
		return 0, fmt.Errorf("baseline list intents: %w", err)
	}
	present := make(map[string]bool, len(existing))
	for _, in := range existing {
		if in.Kind == string(proto.IntentFirewallRule) {
			present[in.Name] = true
		}
	}

	now := time.Now().UTC()
	created := 0
	for _, br := range baselineRules {
		if present[br.name] {
			continue // a rule of this name is already there.
		}
		createdBefore, err := store.BaselineSeeded(ctx, baselineCreatedKey(br.name))
		if err != nil {
			return created, fmt.Errorf("baseline created marker %s: %w", br.name, err)
		}
		if createdBefore {
			continue // an earlier attempt created it and the operator deleted it.
		}
		raw, err := json.Marshal(br.spec)
		if err != nil {
			return created, fmt.Errorf("marshal %s: %w", br.name, err)
		}
		in := &Intent{
			ID:        ulid.Make().String(),
			Kind:      string(proto.IntentFirewallRule),
			Name:      br.name,
			Enabled:   true,
			Spec:      raw,
			CreatedAt: now,
			UpdatedAt: now,
		}
		// The rule and its created marker are one transaction: neither exists
		// without the other.
		if err := w.CreateIntentMarked(ctx, Change{Actor: audit.ActorSystem}, in, baselineCreatedKey(br.name)); err != nil {
			return created, fmt.Errorf("create %s: %w", br.name, err)
		}
		created++
	}
	if _, err := store.MarkBaselineSeeded(ctx, baselineSeedKey); err != nil {
		return created, fmt.Errorf("baseline marker: %w", err)
	}
	log.Printf("firewall: seeded %d baseline rule(s) for firewall node %s", created, nodeID)
	return created, nil
}

// preSeedCluster reports whether a registration is on a cluster whose firewall
// registered before the seed existed, and why: no seed was opened, and the
// cluster already holds an intent of an operator kind with no firewall-intent
// history, or a
// firewall node other than nodeID. A seed a registration opened is never
// pre-seed, so a partial seed finishes.
func preSeedCluster(ctx context.Context, store *Store, nodes FirewallNodeLister, history IntentHistoryReader, nodeID string) (bool, string, error) {
	open, err := store.BaselineSeeded(ctx, baselineOpenKey)
	if err != nil {
		return false, "", fmt.Errorf("baseline open marker: %w", err)
	}
	if open {
		return false, "", nil
	}
	intents, err := store.ListIntents(ctx)
	if err != nil {
		return false, "", fmt.Errorf("baseline list intents: %w", err)
	}
	for _, in := range intents {
		if systemIntentKinds[proto.FirewallIntentKind(in.Kind)] {
			continue // the api writes these itself, before any firewall joins.
		}
		rows, err := history.Query(ctx, audit.Filter{All: true, TargetKind: string(audit.ClassFirewallIntent), TargetID: in.ID}, 0, 1)
		if err != nil {
			return false, "", fmt.Errorf("baseline read intent history: %w", err)
		}
		if len(rows) == 0 {
			return true, "an intent has no history", nil
		}
	}
	fwNodes, err := nodes.ListByRole(ctx, proto.RoleFirewall)
	if err != nil {
		return false, "", fmt.Errorf("baseline list firewall nodes: %w", err)
	}
	for _, n := range fwNodes {
		if n.ID != nodeID {
			return true, "another firewall node is registered", nil
		}
	}
	return false, "", nil
}

// systemIntentKinds are the intent kinds the api creates on its own, with no
// operator acting: dns_forward, which UpsertDNSForward (dnsforward.go) writes
// from the api's start, before any firewall has joined. An older release
// wrote it with no history, so neither its presence nor its history says
// whether the cluster predates the seed. (The seed's own firewall_rule
// creates always come with a baseline marker, so they never reach the check.)
var systemIntentKinds = map[proto.FirewallIntentKind]bool{
	proto.IntentDNSForward: true,
}

// IntentHistoryReader reads audit records (*audit.Store): up to limit rows
// matching f, newest first, below seq before when it is positive.
type IntentHistoryReader interface {
	Query(ctx context.Context, f audit.Filter, before int64, limit int) ([]audit.Row, error)
}

// FirewallNodeLister lists the registered nodes of a role. *inventory.Store
// satisfies it.
type FirewallNodeLister interface {
	ListByRole(ctx context.Context, role proto.NodeRole) ([]*proto.Node, error)
}

// ResumeBaselineSeed is the api's start-time retry of the baseline seed. It
// finishes only a seed that a firewall registration opened and did not finish;
// on a seeded cluster, and on one whose firewall registered before the seed
// existed, it writes nothing. It gives up after bound. A failure is logged at
// warning level through logger and left to the next start or registration.
func ResumeBaselineSeed(ctx context.Context, store *Store, w IntentWriter, nodes FirewallNodeLister, logger *slog.Logger, bound time.Duration) {
	ctx, cancel := context.WithTimeout(ctx, bound)
	defer cancel()
	fwNodes, err := nodes.ListByRole(ctx, proto.RoleFirewall)
	if err != nil {
		logger.WarnContext(ctx, "baseline firewall seed not resumed at start: list firewall nodes", "err", err)
		return
	}
	for _, n := range fwNodes {
		if _, err := seedBaseline(ctx, store, w, nodes, nil, logger, n.ID, true); err != nil {
			logger.WarnContext(ctx, "baseline firewall seed not finished at start", "node_id", n.ID, "err", err)
			continue
		}
		return // the seed is cluster-wide: one success completes it.
	}
}
