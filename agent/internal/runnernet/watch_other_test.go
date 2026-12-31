//go:build !linux

package runnernet

import (
	"context"
	"errors"
	"testing"
)

// TC-1218-17 (other operating systems): WatchFile refuses with
// errors.ErrUnsupported.
func TestTC1218_17_WatchFileUnsupported(t *testing.T) {
	ch, err := WatchFile("/x")(context.Background())
	if ch != nil || !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("WatchFile = %v, %v", ch, err)
	}
}
