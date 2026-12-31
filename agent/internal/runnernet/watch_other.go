//go:build !linux

package runnernet

import (
	"context"
	"errors"
)

// WatchFile needs inotify. On any other OS the Signal refuses with
// errors.ErrUnsupported, so Run never starts watching.
func WatchFile(path string) Signal {
	return func(context.Context) (<-chan struct{}, error) {
		return nil, errors.ErrUnsupported
	}
}
