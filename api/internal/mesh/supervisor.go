package mesh

import (
	"context"
	"errors"
	"log"
)

// Supervisor manages the Headscale container's lifecycle on the
// controlplane node. v0 ships a NoopSupervisor — the api assumes Headscale
// is already running (or, in mock mode, that the MockClient is sufficient).
// v1 will add a DockerSupervisor that:
//
//  1. Writes /var/lib/rasputin/headscale/config.yaml from a template
//     parameterized on Config.Public URL, the internal-CA-signed leaf
//     cert path, and the chosen DERP map.
//  2. Pulls the pinned image (mesh-images.json) if missing.
//  3. `docker run` with the right mount + port bindings.
//  4. Health-checks GET /health on startup.
//  5. Restarts on crash; surfaces failures as mesh change events.
//
// Keeping the interface here lets the rest of the package wire to the
// concrete impl when it lands without API churn.
type Supervisor interface {
	// Start brings Headscale up; idempotent if already running.
	Start(ctx context.Context) error
	// Stop tears it down for graceful shutdown.
	Stop(ctx context.Context) error
	// Healthy reports the current container state.
	Healthy(ctx context.Context) (bool, error)
	// ReconcileAppRecords writes the tailnet app-name DNS projection
	// (fqdn→tailnet IPv4) to Headscale's hot-reloaded extra_records file
	// (ADR-0004 §9). A noop where Headscale isn't self-hosted by us.
	ReconcileAppRecords(fqdnToIP map[string]string) error
	// DropPendingJoins ends every join that has not finished, by ending the
	// process that holds them (T368). dropped is true once that process has
	// ended, with an error beside it when the coordinator is not confirmed
	// healthy again; it is false, with an error, when that is not known.
	DropPendingJoins(ctx context.Context) (dropped bool, err error)
}

// NoopSupervisor is the v0 default. Logs once at start and otherwise
// returns success. Use this when running against the mock client OR when
// an operator is managing Headscale themselves on the same host.
type NoopSupervisor struct {
	announced bool
}

func NewNoopSupervisor() *NoopSupervisor { return &NoopSupervisor{} }

func (s *NoopSupervisor) Start(_ context.Context) error {
	if !s.announced {
		log.Printf("mesh: supervisor is noop — assuming Headscale is managed externally (or mock client is in use)")
		s.announced = true
	}
	return nil
}

func (s *NoopSupervisor) Stop(_ context.Context) error { return nil }
func (s *NoopSupervisor) Healthy(_ context.Context) (bool, error) {
	return true, nil
}

// ReconcileAppRecords is a noop: we don't own the Headscale config when the
// supervisor is noop (external/mock), so we don't write extra_records.
func (s *NoopSupervisor) ReconcileAppRecords(map[string]string) error { return nil }

// DropPendingJoins answers false: a coordinator we don't run can't be
// restarted, so its joins can't be said to be gone.
func (s *NoopSupervisor) DropPendingJoins(context.Context) (bool, error) {
	return false, errors.New("mesh: the private network's coordinator is not managed here, so its unfinished joins can't be dropped")
}
