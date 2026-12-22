package updater

import (
	"context"
	"errors"
	"log/slog"
)

// MeshStarted is the private network's bring-up fact as the commit reads it
// (ARCH-ISP): mesh.Service.StartState. started is true once the container
// is up, the admin key was minted against the running server and the
// default user answered over REST; refusal is the data gate's sentence when
// the latest attempt was held back; changed is closed at the next outcome.
type MeshStarted interface {
	StartState() (started bool, refusal string, changed <-chan struct{})
}

// selfMeshNotStarted is the sentence a self-update records when the private
// network did not start within the self-update window.
const selfMeshNotStarted = "The private network's coordinator did not start after the update."

// SelfMeshCheck is the private network's gate on a control plane's commit of
// its own update, and the retirement of the coordinator data's pre-update
// copy and set-aside copy after it (geekdojo/geekdojo-brain#1037). It
// commits on the start fact and marks bad on the data gate's refusal or on
// a window that runs out with no start.
type SelfMeshCheck struct {
	mesh    MeshStarted
	retirer CopyRetirer
	log     *slog.Logger
}

// NewSelfMeshCheck builds the check. Every collaborator is required.
func NewSelfMeshCheck(m MeshStarted, retirer CopyRetirer, log *slog.Logger) (*SelfMeshCheck, error) {
	switch {
	case m == nil:
		return nil, errors.New("updater: self-update mesh check: the mesh is nil")
	case retirer == nil:
		return nil, errors.New("updater: self-update mesh check: the copy retirer is nil")
	case log == nil:
		return nil, errors.New("updater: self-update mesh check: the logger is nil")
	}
	return &SelfMeshCheck{mesh: m, retirer: retirer, log: log}, nil
}

// Pass reads the fact first: started passes even when window has already
// run out (a check before it may have waited past it), and a gate refusal
// is false with its sentence at once. Otherwise it waits on the fact's
// changed, window and ctx, reading the fact again after every wake. A
// cancelled ctx (the api stopping) is ctx's error and no verdict, tested
// before any window verdict: the window derives from ctx, so both are done
// together and select may pick either. A window, or ctx deadline, that ends
// with no start is false with the not-started sentence.
func (c *SelfMeshCheck) Pass(ctx, window context.Context, nodeID, jobID string, _ func(string)) (bool, string, error) {
	for {
		started, refusal, changed := c.mesh.StartState()
		switch {
		case started:
			c.log.InfoContext(ctx, "private network started for the self-update commit",
				"component", "updater", "event", "updater.self_update_mesh_started", "node_id", nodeID, "job_id", jobID)
			return true, "", nil
		case refusal != "":
			c.log.WarnContext(ctx, "private network held stopped by its data check; marking the self-update bad",
				"component", "updater", "event", "updater.self_update_mesh_refused", "node_id", nodeID, "job_id", jobID,
				"reason", refusal)
			return false, refusal, nil
		}
		// window is read before ctx, and ctx once: a cancel of ctx is set on
		// ctx before it reaches the window derived from it, so a window
		// cancelled by ctx always finds ctxErr set, and a cancel landing
		// after the ctx read is caught on the next wake.
		windowErr := window.Err()
		ctxErr := ctx.Err()
		if errors.Is(ctxErr, context.Canceled) {
			return false, "", ctxErr
		}
		if windowErr != nil || ctxErr != nil {
			c.log.WarnContext(ctx, "private network did not start in the self-update window; marking the self-update bad",
				"component", "updater", "event", "updater.self_update_mesh_not_started", "node_id", nodeID, "job_id", jobID)
			return false, selfMeshNotStarted, nil
		}
		select {
		case <-changed:
		case <-window.Done():
		case <-ctx.Done():
		}
	}
}

// Committed retires the coordinator data's pre-update copy and its
// set-aside copy once the agent has accepted mark-good for jobID. A failed
// retirement does not undo the commit: the retirer has logged it at ERROR.
func (c *SelfMeshCheck) Committed(ctx context.Context, jobID string) {
	_ = c.retirer.RetireCopy(ctx, jobID)
}
