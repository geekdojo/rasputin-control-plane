package api

import (
	"context"
	"errors"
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
// board, which boards a pool job is on, the BMC host and coordinator rule in
// both directions (geekdojo/geekdojo-brain#1233), and the updater's holds for
// the fleet preview and waiting view.
type nodeClaims interface {
	ApplyRunning(ctx context.Context, caps authz.Set, nodes []*proto.Node) error
	BMCHostRefusals(ctx context.Context, nodes []string) (map[string]string, error)
	CoordinatorRefusal(ctx context.Context, node string) (string, error)
	updater.PoolHolds
}

// SetNodeClaims wires the runner-pool holds. Unset, GET /api/nodes carries
// no running list, GET /api/bmc/config no warnings, the fleet preview marks
// no waits, the waiting view is empty, and a runner pool's coordinator is
// not installed (its BMC host rule cannot be checked).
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

// The waiting view's and Update now's failures (ERR-BOUNDARY): the cause is
// logged under the correlation id, and the person reads a fixed sentence.
const (
	codeFleetWaitingUnread = "fleet_waiting_unread"
	msgFleetWaitingUnread  = "The boards this run waits on could not be read. Try again."
	codeUpdateNowFailed    = "update_now_failed"
	msgUpdateNowFailed     = "Update now could not stop the CI job on this board. Try again."
)

// GET /api/updates/system/{id}/waiting — the boards an open fleet run waits
// on, with what a person reads about each (geekdojo/geekdojo-brain#1229).
func (s *Server) handleFleetWaiting(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("id")
	v, err := updater.FleetWaiting(r.Context(), s.fleetWaitingDeps(), runID)
	if err != nil {
		s.writeCodedFailure(w, r, http.StatusInternalServerError, codeFleetWaitingUnread, msgFleetWaitingUnread,
			slog.String("run_id", runID), slog.String("err", err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// POST /api/updates/system/{id}/nodes/{nodeId}/update-now — Update now:
// stop the CI job a waiting board waits for, then update it. A board the
// run is not waiting on, or a runner still starting, is a 409 that changes
// nothing.
func (s *Server) handleUpdateNow(w http.ResponseWriter, r *http.Request) {
	runID, node := r.PathValue("id"), r.PathValue("nodeId")
	err := updater.UpdateNow(r.Context(), s.fleetWaitingDeps(), runID, node)
	var refused *updater.UpdateNowRefusal
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.As(err, &refused):
		writeError(w, http.StatusConflict, refused.Message)
	default:
		s.writeCodedFailure(w, r, http.StatusInternalServerError, codeUpdateNowFailed, msgUpdateNowFailed,
			slog.String("run_id", runID), slog.String("node_id", node), slog.String("err", err.Error()))
	}
}

func (s *Server) fleetWaitingDeps() updater.FleetWaitingDeps {
	return updater.FleetWaitingDeps{Jobs: s.store, Nodes: s.inv, Holds: s.updaterHolds(), SelfNodeID: s.selfNodeID}
}

// hostJobWarnings is the BMC settings' warning for each of nodes running a
// pool's CI job, or nil when none does or it could not be read.
func (s *Server) hostJobWarnings(ctx context.Context, nodes []*proto.Node) map[string]string {
	if s.nodeClaims == nil {
		return nil
	}
	use, err := s.nodeClaims.Busy(ctx, nodeIDs(nodes))
	if err != nil || len(use) == 0 {
		return nil
	}
	out := make(map[string]string, len(use))
	for id := range use {
		out[id] = fmt.Sprintf(msgHostJobWarning, id)
	}
	return out
}

// nodeIDs is each of nodes' id, in order.
func nodeIDs(nodes []*proto.Node) []string {
	ids := make([]string, len(nodes))
	for i, n := range nodes {
		ids[i] = n.ID
	}
	return ids
}
