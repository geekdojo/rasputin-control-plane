package radius

import (
	"context"
	"fmt"

	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// LeafConsumerName is the server leaf's name in the controlplane CA's sweep.
const LeafConsumerName = "radius"

// ServerLeafSpec is the RADIUS server's leaf under the controlplane CA:
// serverAuth, with radius.<cid>.internal as its CommonName and its only
// DNS SAN, and no IP SAN. The caller fits it to the CA's constraints.
func ServerLeafSpec(clusterID string) tlsca.LeafSpec {
	name := proto.RadiusServerName(clusterID)
	return tlsca.LeafSpec{Usage: tlsca.UsageServer, CommonName: name, DNSNames: []string{name}, ExactDNSNames: true}
}

// enabledReader is the slice of Store the leaf consumer reads.
type enabledReader interface {
	Get(ctx context.Context) (State, error)
}

// LeafConsumer is the server leaf's entry in the controlplane CA's sweep.
// While RADIUS is disabled it wants no leaf (tlsca.ErrLeafNotWanted). A
// renewed leaf is served only by a new container, so Reload submits a
// converge, whose hash sees the new leaf's fingerprint.
func LeafConsumer(store enabledReader, cp *tlsca.CA, leafDir, clusterID string, submitConverge func(ctx context.Context) error) tlsca.LeafConsumer {
	return tlsca.LeafConsumer{
		Name: LeafConsumerName,
		Dir:  leafDir,
		Spec: func() (tlsca.LeafSpec, error) {
			st, err := store.Get(context.Background())
			if err != nil {
				return tlsca.LeafSpec{}, fmt.Errorf("radius leaf: %w", err)
			}
			if !st.Enabled {
				return tlsca.LeafSpec{}, tlsca.ErrLeafNotWanted
			}
			return cp.Fit(ServerLeafSpec(clusterID)), nil
		},
		Reload: func(ctx context.Context, _ tlsca.LeafPaths) error { return submitConverge(ctx) },
	}
}
