package runnerworker

import (
	"context"
	"errors"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// WorkerRef names one worker to the network policy: its reservation, its
// deterministic container name and the labels it carries (which include
// proto.RunnerWorkerScopeLabels, so anything the policy starts for it can
// carry them too).
type WorkerRef struct {
	Scope  proto.RunnerWorkerScope
	Name   string
	Labels map[string]string
}

// NetworkAttachment is what the policy gives a worker: the network it is
// created on. geekdojo/geekdojo-brain#1218 adds the egress proxy's memory
// reservation and environment here, with their verify rows.
type NetworkAttachment struct {
	Network string
}

// NetworkPolicy is the worker network seam (geekdojo/geekdojo-brain#1218).
// No worker is created unless Prepare succeeded, and verify requires the
// container's network to equal the attachment.
//
// Lookup is the one source of the expected network for a worker that already
// exists (a replayed admission and Service.Recheck): a side-effect-free read
// of what Prepare returned for ref. The expected network is never read from
// the container being checked (F-1217-13).
type NetworkPolicy interface {
	Prepare(ctx context.Context, ref WorkerRef) (NetworkAttachment, error)
	Lookup(ctx context.Context, ref WorkerRef) (NetworkAttachment, error)
	Release(ctx context.Context, ref WorkerRef) error
}

// errNoNetworkPolicy is every Unavailable answer.
var errNoNetworkPolicy = errors.New("runnerworker: no worker network policy is wired")

// Unavailable is the policy of a release with no worker network: it prepares
// nothing, so no worker can be created. The composition root wires it until
// geekdojo/geekdojo-brain#1218, and a node wired with it neither subscribes
// the verbs nor advertises the capability.
type Unavailable struct{}

// Prepare refuses.
func (Unavailable) Prepare(context.Context, WorkerRef) (NetworkAttachment, error) {
	return NetworkAttachment{}, errNoNetworkPolicy
}

// Lookup refuses.
func (Unavailable) Lookup(context.Context, WorkerRef) (NetworkAttachment, error) {
	return NetworkAttachment{}, errNoNetworkPolicy
}

// Release has nothing to release.
func (Unavailable) Release(context.Context, WorkerRef) error { return nil }
