package api

import (
	"context"

	"github.com/geekdojo/rasputin-control-plane/api/internal/catalogsync"
)

// nopRecorder is the runner-pool recorder catalogsync.New requires, for the
// handler tests, which record nothing (geekdojo/geekdojo-brain#1228).
type nopRecorder struct{}

func (nopRecorder) RecordRunnerPoolVersions(context.Context, []catalogsync.RunnerPoolVersion) error {
	return nil
}
