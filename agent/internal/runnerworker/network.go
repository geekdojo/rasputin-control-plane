package runnerworker

import (
	"context"
	"errors"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// WorkerRef names one worker to the network policy: its reservation, its
// deterministic container name, the labels it carries (which include
// proto.RunnerWorkerScopeLabels, so anything the policy starts for it can
// carry them too) and the reach the owner chose for it.
type WorkerRef struct {
	Scope  proto.RunnerWorkerScope
	Name   string
	Labels map[string]string
	Reach  proto.RunnerWorkerReach
}

// NetworkAttachment is what the policy gives a worker: the networks it is
// created on, in order (the first is its NetworkMode), and the environment
// it is created with, which may hold only the proxy variables in
// allowedAttachmentEnv. verify requires both on the container.
type NetworkAttachment struct {
	Networks []string
	Env      map[string]string
}

// NetworkPolicy is the worker network seam; the agent wires runnernet behind
// it (geekdojo/geekdojo-brain#1219). No worker is created unless Prepare
// succeeded, verify requires the container's networks and environment to
// equal the attachment, and no worker is started unless Verify succeeded.
//
// Lookup is the one source of the expected attachment for a worker that
// already exists (a replayed admission, Service.Recheck and Service.Start):
// a side-effect-free read of what Prepare returned for ref. The expected
// attachment is never read from the container being checked (F-1217-13).
type NetworkPolicy interface {
	Prepare(ctx context.Context, ref WorkerRef) (NetworkAttachment, error)
	Lookup(ctx context.Context, ref WorkerRef) (NetworkAttachment, error)
	Verify(ctx context.Context, ref WorkerRef) error
	Release(ctx context.Context, ref WorkerRef) error
}

// errNoNetworkPolicy is every Unavailable answer.
var errNoNetworkPolicy = errors.New("runnerworker: no worker network policy is wired")

// Unavailable is the policy of a node whose worker network service could not
// be built: it prepares nothing, so no worker can be created. A node wired
// with it neither subscribes the verbs nor advertises the capability.
type Unavailable struct{}

// Prepare refuses.
func (Unavailable) Prepare(context.Context, WorkerRef) (NetworkAttachment, error) {
	return NetworkAttachment{}, errNoNetworkPolicy
}

// Lookup refuses.
func (Unavailable) Lookup(context.Context, WorkerRef) (NetworkAttachment, error) {
	return NetworkAttachment{}, errNoNetworkPolicy
}

// Verify refuses.
func (Unavailable) Verify(context.Context, WorkerRef) error { return errNoNetworkPolicy }

// Release has nothing to release.
func (Unavailable) Release(context.Context, WorkerRef) error { return nil }
