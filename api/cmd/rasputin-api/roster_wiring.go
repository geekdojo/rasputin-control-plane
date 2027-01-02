package main

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/nats-io/nats.go"

	"github.com/geekdojo/rasputin-control-plane/api/internal/bmc"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh"
	"github.com/geekdojo/rasputin-control-plane/api/internal/roster"
	"github.com/geekdojo/rasputin-control-plane/api/internal/setup"
)

// meshClientNodes lists Headscale's devices through the mesh service's
// current client. The service swaps its client once a self-hosted Headscale
// is up, so the client is read on every call, never captured.
type meshClientNodes struct{ svc *mesh.Service }

func (m meshClientNodes) ListNodes(ctx context.Context) ([]mesh.HSNode, error) {
	return m.svc.Client().ListNodes(ctx)
}

// bmcHostSetting reads the configured BMC host (bmc.host_node_id) for the
// roster's BMC line (geekdojo/geekdojo-brain#1300). It reads the store
// directly rather than through bmc.Service's HostFn, which turns a read error
// into "": the roster must fail its build on a read error, never drop the
// BMC's line.
type bmcHostSetting struct{ store *setup.Store }

func (b bmcHostSetting) Host(ctx context.Context) (string, error) {
	return b.store.Get(ctx, setup.KeyBMCHostNode)
}

// FormerHosts reads the nodes barred for good for having run a BMC through
// bmc.FormerHosts, the list's one parser (geekdojo/geekdojo-brain#1233): a
// read or parse failure is an error, never an empty list.
func (b bmcHostSetting) FormerHosts(ctx context.Context) ([]string, error) {
	return bmc.FormerHosts(ctx, b.store)
}

// wireRoster builds the SSH guard's cluster roster service
// (geekdojo/geekdojo-brain#1299), registers roster.converge and subscribes
// its event trigger to inventory's changes on nc. The refresh pass is the
// scheduler's entry in reconcileEntries; the guard alert is set on the
// alerts service once that exists.
func wireRoster(ctx context.Context, nodes roster.Nodes, meshSvc *mesh.Service, devices roster.Devices, setupStore *setup.Store, runner *jobs.Runner, nc *nats.Conn, logger *slog.Logger) (*roster.Service, error) {
	svc, err := roster.New(roster.Options{Nodes: nodes, Mesh: meshClientNodes{svc: meshSvc}, Devices: devices, BMC: bmcHostSetting{store: setupStore}, Jobs: runner, Log: logger})
	if err != nil {
		return nil, err
	}
	runner.Register(svc.Workflow())
	if _, err := svc.Subscribe(ctx, nc); err != nil {
		return nil, fmt.Errorf("roster: %w", err)
	}
	return svc, nil
}
