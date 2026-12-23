package alerts

import (
	"context"
	"time"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// SetMeshSignInAlerts wires the mesh-signin-paused warning
// (mesh.SignInWatch.Alerts, geekdojo/geekdojo-brain#1035). Set before List.
// A func, like SetAppDoorReachAlerts, so this package does not depend on
// mesh.
func (s *Service) SetMeshSignInAlerts(fn func(ctx context.Context, now time.Time) []proto.Alert) {
	s.meshSignInAlerts = fn
}
