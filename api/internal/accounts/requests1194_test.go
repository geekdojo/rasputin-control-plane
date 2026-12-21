package accounts

import (
	"context"
	"sync"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
)

// fixedRaise is a RaiseJudge with a fixed answer; it records each change
// it is asked about (geekdojo/geekdojo-brain#1194).
type fixedRaise struct {
	mu  sync.Mutex
	up  bool
	err error
	got []authz.RoleChange
}

func (f *fixedRaise) Raises(_ context.Context, ch authz.RoleChange) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.got = append(f.got, ch)
	return f.up, f.err
}
