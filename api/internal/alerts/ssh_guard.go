package alerts

import (
	"context"
	"time"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// SetSSHGuardAlerts wires each compute's SSH guard alert (roster.Service.Alerts,
// geekdojo/geekdojo-brain#1299). Set before List. A func, like
// SetMeshOwedAlerts, so this package does not depend on roster.
func (s *Service) SetSSHGuardAlerts(fn func(ctx context.Context, now time.Time) []proto.Alert) {
	s.sshGuardAlerts = fn
}
