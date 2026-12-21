package firewall

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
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
// so a retry after a partial seed creates no duplicates. Once the marker is set
// the call is a read-only no-op, so a baseline rule the operator later DELETES
// does not resurrect: the marker is never cleared.
//
// nodeID is used only for logging (the guard is cluster-global, not per-node).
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
func SeedBaselineRules(ctx context.Context, store *Store, w IntentWriter, nodeID string) (int, error) {
	seedMu.Lock()
	defer seedMu.Unlock()

	done, err := store.BaselineSeeded(ctx, baselineSeedKey)
	if err != nil {
		return 0, fmt.Errorf("baseline marker: %w", err)
	}
	if done {
		return 0, nil // cluster already seeded — never reseed.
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
			continue // written by an earlier, partial seed.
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
		if err := w.CreateIntent(ctx, Change{Actor: audit.ActorSystem}, in); err != nil {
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
