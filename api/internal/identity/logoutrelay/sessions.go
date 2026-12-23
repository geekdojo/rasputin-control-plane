package logoutrelay

import (
	"context"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// Recording is the revoker's session ender (accounts.RevokeSessions) that
// opens the person's register entry for the running job before each session
// end, so the relays the identity service's logout tokens cause during the
// call are attributed to that job.
type Recording struct {
	Inner accounts.RevokeSessions
	Reg   *Register
}

// EndAll opens sub's entry, then ends every online session.
func (r Recording) EndAll(ctx context.Context, sub string) error {
	r.Reg.open(sub, jobs.JobIDFromContext(ctx))
	return r.Inner.EndAll(ctx, sub)
}

// EndAllExcept opens sub's entry, then ends every online session but keep.
func (r Recording) EndAllExcept(ctx context.Context, sub, keep string) (int, error) {
	r.Reg.open(sub, jobs.JobIDFromContext(ctx))
	return r.Inner.EndAllExcept(ctx, sub, keep)
}

// EndOffline opens sub's entry, then ends every offline session.
func (r Recording) EndOffline(ctx context.Context, sub string) (int, error) {
	r.Reg.open(sub, jobs.JobIDFromContext(ctx))
	return r.Inner.EndOffline(ctx, sub)
}
