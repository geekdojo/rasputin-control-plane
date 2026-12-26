//go:build !linux

package netlinkwatch

import (
	"context"
	"errors"
	"fmt"
)

// Subscribe is Linux-only: no other platform delivers rtnetlink events.
func Subscribe(context.Context, Config) (<-chan struct{}, error) {
	return nil, fmt.Errorf("address change events: %w", errors.ErrUnsupported)
}
