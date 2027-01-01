package demand

import "context"

// Unavailable is the Pool the coordinator ships with until #1230's adapter
// replaces it: every call is refused with unsupported, so capacity reads 0,
// every set advertises 0 and nothing is launched.
type Unavailable struct{}

var _ Pool = Unavailable{}

func unsupported(op string) error { return &Refusal{Op: op, Code: CodeUnsupported} }

// Capacity refuses with unsupported.
func (Unavailable) Capacity(context.Context) (Capacity, error) {
	return Capacity{}, unsupported("capacity")
}

// Reserve refuses with unsupported.
func (Unavailable) Reserve(context.Context, ReserveRequest) (Reservation, uint64, error) {
	return Reservation{}, 0, unsupported("reserve")
}

// Start refuses with unsupported.
func (Unavailable) Start(context.Context, StartRequest) (uint64, error) {
	return 0, unsupported("start")
}

// Release refuses with unsupported.
func (Unavailable) Release(context.Context, string, string) (uint64, error) {
	return 0, unsupported("release")
}

// Retire refuses with unsupported.
func (Unavailable) Retire(context.Context, string, string) (uint64, error) {
	return 0, unsupported("retire")
}

// Reservations refuses with unsupported.
func (Unavailable) Reservations(context.Context, string, uint64) (Snapshot, error) {
	return Snapshot{}, unsupported("reservations")
}
