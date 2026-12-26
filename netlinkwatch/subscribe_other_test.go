//go:build !linux

package netlinkwatch

import (
	"context"
	"errors"
	"testing"
)

// TC-1293-13 (f): off Linux there are no rtnetlink events, and Subscribe says
// so with errors.ErrUnsupported rather than a channel that never signals.
func TestSubscribe_TC1293_13_UnsupportedOffLinux(t *testing.T) {
	ch, err := Subscribe(context.Background(), Config{Groups: GroupIPv4IfAddr | GroupIPv4Route})
	if !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("Subscribe err = %v, want errors.ErrUnsupported", err)
	}
	if ch != nil {
		t.Fatal("Subscribe returned a channel with its error, want nil")
	}
}
