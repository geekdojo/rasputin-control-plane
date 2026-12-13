package auth

import (
	"context"
	"strings"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
)

// MeSink tells an account's open consoles that something about the account
// changed, from the sign-in history drain (geekdojo/geekdojo-brain#319): a
// stored user event naming the account (a sign-in, a credential stored or
// removed), except a failed sign-in, and an admin event at the account's
// resource (users/<id>, or anything under it). The console then reads its
// own Profile again (/ws/me). It does no I/O and never logs.
type MeSink struct{ hub *MeEvents }

// NewMeSink is the sink over hub. It refuses a nil hub.
func NewMeSink(hub *MeEvents) (*MeSink, error) {
	if hub == nil {
		return nil, errNilDep("NewMeSink")
	}
	return &MeSink{hub: hub}, nil
}

// UserEvent signals the event's account, unless it names none or is a
// failed sign-in.
func (s *MeSink) UserEvent(_ context.Context, e events.UserEvent) {
	if e.UserID == "" || e.Type == "LOGIN_ERROR" {
		return
	}
	s.hub.Changed(e.UserID)
}

// AdminEvent signals the account whose resource the event changed.
func (s *MeSink) AdminEvent(_ context.Context, e events.AdminEvent) {
	rest, ok := strings.CutPrefix(e.ResourcePath, "users/")
	if !ok {
		return
	}
	id, _, _ := strings.Cut(rest, "/")
	if id == "" {
		return
	}
	s.hub.Changed(id)
}
