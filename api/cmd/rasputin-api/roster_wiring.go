package main

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/nats-io/nats.go"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh"
	"github.com/geekdojo/rasputin-control-plane/api/internal/roster"
)

// meshClientNodes lists Headscale's devices through the mesh service's
// current client. The service swaps its client once a self-hosted Headscale
// is up, so the client is read on every call, never captured.
type meshClientNodes struct{ svc *mesh.Service }

func (m meshClientNodes) ListNodes(ctx context.Context) ([]mesh.HSNode, error) {
	return m.svc.Client().ListNodes(ctx)
}

// wireRoster builds the SSH guard's cluster roster service
// (geekdojo/geekdojo-brain#1299), registers roster.converge and subscribes
// its event trigger to inventory's changes on nc. The refresh pass is the
// scheduler's entry in reconcileEntries; the guard alert is set on the
// alerts service once that exists.
func wireRoster(ctx context.Context, nodes roster.Nodes, meshSvc *mesh.Service, devices roster.Devices, runner *jobs.Runner, nc *nats.Conn, logger *slog.Logger) (*roster.Service, error) {
	svc, err := roster.New(roster.Options{Nodes: nodes, Mesh: meshClientNodes{svc: meshSvc}, Devices: devices, Jobs: runner, Log: logger})
	if err != nil {
		return nil, err
	}
	runner.Register(svc.Workflow())
	if _, err := svc.Subscribe(ctx, nc); err != nil {
		return nil, fmt.Errorf("roster: %w", err)
	}
	return svc, nil
}
