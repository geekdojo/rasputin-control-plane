package signingkey

import (
	"context"
	"log/slog"
	"sync"
)

// RunWrapped runs migrations.All as job jobID, with m0001 wrapped by
// k.Reinstalled through migrations.Around, as the composition root builds
// the runner. This package cannot import migrations, which imports it, so
// the external test package sets it (wrapped_hook_test.go).
var RunWrapped func(ctx context.Context, k *Keeper, admin Admin, lock *sync.Mutex, log *slog.Logger, jobID string) ([]int, error)
