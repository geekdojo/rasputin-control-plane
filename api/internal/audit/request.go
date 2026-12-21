package audit

import (
	"context"
	"net/netip"
)

// Request is what the route gate knows about the request a record is made
// under: its correlation id, the client that carried it and its source.
type Request struct {
	Ref    string
	Via    string
	Source netip.Addr
}

type requestKey struct{}

// WithRequest returns ctx carrying req, for a feed further in (the runner) to
// record under the same correlation id the response carries.
func WithRequest(ctx context.Context, req Request) context.Context {
	return context.WithValue(ctx, requestKey{}, req)
}

// RequestFrom is the request ctx carries, or false.
func RequestFrom(ctx context.Context) (Request, bool) {
	req, ok := ctx.Value(requestKey{}).(Request)
	return req, ok
}
