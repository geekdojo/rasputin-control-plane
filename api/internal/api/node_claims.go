package api

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/updater"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// nodeClaims is what the api reads from the runner-pool holds
// (geekdojo/geekdojo-brain#1229; *runnerpools.Holds): what runs on each
// board, which boards a pool job is on, and the updater's holds for the
// fleet preview and waiting view.
type nodeClaims interface {
	ApplyRunning(ctx context.Context, caps authz.Set, nodes []*proto.Node) error
	updater.PoolHolds
}

// SetNodeClaims wires the runner-pool holds. Unset, GET /api/nodes carries
// no running list, GET /api/bmc/config no warnings, the fleet preview marks
// no waits, and the waiting view is empty.
func (s *Server) SetNodeClaims(c nodeClaims) { s.nodeClaims = c }

// msgHostJobWarning is the BMC settings' sentence for a board running a
// pool's CI job.
const msgHostJobWarning = "Making %s the BMC host ends the CI job running on it now. GitHub marks that job failed, which can take about 10 minutes."

// applyRunning sets each node's running list for the caller. A failed read
// leaves it unset and logs once; the nodes are served anyway.
func (s *Server) applyRunning(r *http.Request, nodes []*proto.Node) {
	if s.nodeClaims == nil {
		return
	}
	var caps authz.Set
	if p, ok := auth.PrincipalFrom(r.Context()); ok {
		caps = p.Capabilities()
	}
	if err := s.nodeClaims.ApplyRunning(r.Context(), caps, nodes); err != nil {
		for _, n := range nodes {
			n.Running = nil
		}
		s.log.LogAttrs(r.Context(), slog.LevelWarn, "what runs on each node could not be read",
			slog.String("component", "api"), slog.String("event", "node_running_unread"), slog.String("err", err.Error()))
	}
}

// updaterHolds is the holds for the updater, or nil: never a nil pointer in
// a non-nil interface.
func (s *Server) updaterHolds() updater.PoolHolds {
	if s.nodeClaims == nil {
		return nil
	}
	return s.nodeClaims
}

// GET /api/updates/system/{id}/waiting — the boards an open fleet run waits
// on, with what a person reads about each.
func (s *Server) handleFleetWaiting(w http.ResponseWriter, r *http.Request) {
	v, err := updater.FleetWaiting(r.Context(), updater.FleetWaitingDeps{Jobs: s.store, Nodes: s.inv,
		Holds: s.updaterHolds(), SelfNodeID: s.selfNodeID}, r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// hostJobWarnings is the BMC settings' warning for each of nodes running a
// pool's CI job, or nil when none does or it could not be read.
func (s *Server) hostJobWarnings(ctx context.Context, nodes []*proto.Node) map[string]string {
	if s.nodeClaims == nil {
		return nil
	}
	ids := make([]string, len(nodes))
	for i, n := range nodes {
		ids[i] = n.ID
	}
	use, err := s.nodeClaims.Busy(ctx, ids)
	if err != nil || len(use) == 0 {
		return nil
	}
	out := make(map[string]string, len(use))
	for id := range use {
		out[id] = fmt.Sprintf(msgHostJobWarning, id)
	}
	return out
}
