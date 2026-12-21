package api

import (
	"context"
	"fmt"
	"sync/atomic"

	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
)

// failSwitch makes a switchRecorder fail every write while it is on.
type failSwitch struct{ on atomic.Bool }

// switchRecorder is the fixture's audit recorder: the real Recorder, or a
// write that fails as an unavailable record does while fail is on.
type switchRecorder struct {
	rec  *audit.Recorder
	fail *failSwitch
}

func (s switchRecorder) Record(ctx context.Context, r audit.Record) error {
	if s.fail.on.Load() {
		return fmt.Errorf("%w: the test switched the record off", audit.ErrUnavailable)
	}
	return s.rec.Record(ctx, r)
}
