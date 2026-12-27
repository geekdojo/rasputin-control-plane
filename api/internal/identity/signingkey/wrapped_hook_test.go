package signingkey_test

import (
	"context"
	"crypto/rand"
	"log/slog"
	"sync"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/migrations"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/signingkey"
)

func init() {
	signingkey.RunWrapped = func(ctx context.Context, k *signingkey.Keeper, admin signingkey.Admin, lock *sync.Mutex, log *slog.Logger, jobID string) ([]int, error) {
		all, err := migrations.Around(migrations.All, migrations.SigningKeyID, k.Reinstalled)
		if err != nil {
			return nil, err
		}
		r, err := migrations.New(migrations.Deps{Admin: admin, Realm: "rasputin", Lock: lock, All: all,
			Rand: rand.Reader, Now: func() time.Time { return time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC) }, Log: log})
		if err != nil {
			return nil, err
		}
		return r.RunJob(ctx, jobID)
	}
}
