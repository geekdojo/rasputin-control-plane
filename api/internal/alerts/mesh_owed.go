package alerts

import (
	"context"
	"time"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// SetMeshOwedAlerts wires the mesh-device-expiry-owed warning
// (mesh.Service.OwedExpiryAlerts, geekdojo/geekdojo-brain#1036). Set before
// List. A func, like SetMeshSignInAlerts, so this package does not depend on
// mesh.
func (s *Service) SetMeshOwedAlerts(fn func(ctx context.Context, now time.Time) []proto.Alert) {
	s.meshOwedAlerts = fn
}
