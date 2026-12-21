package alerts

import (
	"context"
	"time"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// SetRadiusAlerts wires the RADIUS server's alert source
// (radius.Converger.Alerts, geekdojo/geekdojo-brain#1042). List passes it
// its own ctx and the injected clock's now. Nil means no such alert.
func (s *Service) SetRadiusAlerts(fn func(ctx context.Context, now time.Time) []proto.Alert) {
	s.radiusAlerts = fn
}
