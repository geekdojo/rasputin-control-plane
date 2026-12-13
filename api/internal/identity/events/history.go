package events

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// History reads one person's stored user events, newest first, for Profile's
// "where it works" and "used" (geekdojo/geekdojo-brain#319). It is a read of
// the same stored events the drain pages, by the person, not a stream: it
// keeps no mark and delivers nothing. It logs nothing.
type History struct {
	admin Admin
	realm string
}

// NewHistory is the reader over admin, in realm. It refuses a nil admin or
// an empty realm, and does no I/O.
func NewHistory(admin Admin, realm string) (*History, error) {
	switch {
	case admin == nil:
		return nil, errors.New("events: NewHistory: admin is nil")
	case realm == "":
		return nil, errors.New("events: NewHistory: realm is empty")
	}
	return &History{admin: admin, realm: realm}, nil
}

// ForUser is sub's newest stored user events of the given types, at most
// limit of them, newest first as the identity service returns them. An empty
// sub, no type or a limit below one is an error, and so is a read that fails;
// the error never names sub.
func (h *History) ForUser(ctx context.Context, sub string, types []string, limit int) ([]UserEvent, error) {
	if sub == "" || len(types) == 0 || limit < 1 {
		return nil, errors.New("events: ForUser needs a user, a type and a positive limit")
	}
	var b strings.Builder
	b.WriteString("/admin/realms/" + url.PathEscape(h.realm) + "/events?user=" + url.QueryEscape(sub))
	for _, t := range types {
		b.WriteString("&type=" + url.QueryEscape(t))
	}
	b.WriteString("&max=" + strconv.Itoa(limit))
	var reps []userRep
	if _, err := h.admin.Admin(ctx, http.MethodGet, b.String(), nil, &reps); err != nil {
		return nil, fmt.Errorf("events: read a person's events: %w", err)
	}
	out := make([]UserEvent, 0, len(reps))
	for _, r := range reps {
		out = append(out, r.event())
	}
	return out, nil
}
