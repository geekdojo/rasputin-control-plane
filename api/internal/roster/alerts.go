package roster

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// AlertIDPrefix starts every SSH guard alert's id; the node id follows.
const AlertIDPrefix = "ssh-guard:"

// WriteRemedy is the failed/write alert's remedy (F-1299-24).
const WriteRemedy = "Free space on this node's data partition (/var/lib/rasputin); the guard recovers by itself within 5 minutes."

// Alerts is the SSH guard alert for each online compute, derived from the
// sshGuard value its current registration reports: crit for failed, warn for
// closed, none for any other state or for no report. An offline compute
// raises none: what it last reported is not its state now. The alert clears
// on the registration that reports another state.
//
// It is wired through alerts.Service.SetSSHGuardAlerts. A failed inventory
// read gives no guard alerts; the aggregator's own node read reports that
// failure.
func (s *Service) Alerts(ctx context.Context, now time.Time) []proto.Alert {
	nodes, err := s.b.nodes.List(ctx)
	if err != nil {
		s.log.WarnContext(ctx, "roster: SSH guard alerts not derived: the inventory could not be read", "err", err.Error())
		return nil
	}
	s.b.nodes.Presence(ctx, nodes)
	var out []proto.Alert
	for _, n := range nodes {
		if n.Role != proto.RoleCompute || n.Status != proto.StatusOnline {
			continue
		}
		v, _ := n.Metadata[proto.MetadataSSHGuard].(string)
		state, reason := proto.ParseSSHGuardReport(v)
		var sev proto.AlertSeverity
		var detail string
		switch state {
		case proto.SSHGuardFailed:
			sev = proto.AlertCrit
			switch reason {
			case proto.SSHGuardReasonWrite:
				detail = "The node could not write its cluster roster to disk, so its SSH rules are not up to date. " + WriteRemedy
			case proto.SSHGuardReasonDrift:
				detail = "The node's SSH guard did not apply the cluster roster the node holds, so its SSH rules may be out of date."
			default:
				detail = "The node's SSH guard could not apply its rules, so it keeps the last rules it applied."
			}
		case proto.SSHGuardClosed:
			sev = proto.AlertWarn
			detail = "The node's SSH guard refused its cluster roster, so the node allows no outgoing SSH until a valid roster arrives."
		default:
			continue
		}
		out = append(out, proto.Alert{
			ID:          AlertIDPrefix + n.ID,
			Severity:    sev,
			Source:      proto.AlertSourceNode,
			Title:       fmt.Sprintf("Node %s: SSH guard %s", n.ID, v),
			Detail:      detail,
			Since:       now,
			RelatedKind: "node",
			RelatedID:   n.ID,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
