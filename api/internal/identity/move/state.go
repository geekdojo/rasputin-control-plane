package move

import (
	"context"
	"errors"
	"fmt"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
)

// OldUsers is the pre-update operators (*auth.Store).
type OldUsers interface {
	CountUsers(ctx context.Context) (int, error)
	ListUsers(ctx context.Context) ([]*auth.User, error)
}

// Persons is the realm's persons (*accounts.Users).
type Persons interface {
	People(ctx context.Context) ([]accounts.Account, error)
	Read(ctx context.Context, sub string) (accounts.Person, error)
}

// Removed is the removed-name list (*removednames.Store).
type Removed interface {
	Removed(ctx context.Context, name, email string) (bool, error)
}

// State is the move's facts: whether a move is pending (Identity 5.5's
// commit gate reads it, geekdojo/geekdojo-brain#1008), and C9's state,
// which the lost-accounts alert reads.
type State struct {
	old     OldUsers
	records Records
	persons Persons
	removed Removed
}

// NewState returns the State over its collaborators. It refuses a nil one
// and does no I/O.
func NewState(old OldUsers, records Records, persons Persons, removed Removed) (*State, error) {
	if old == nil || records == nil || persons == nil || removed == nil {
		return nil, errors.New("move: NewState: a collaborator is nil")
	}
	return &State{old: old, records: records, persons: persons, removed: removed}, nil
}

// Pending reports whether old operators exist and no move is recorded.
// Every read error is returned, never read as false (ERR-CLOSED).
func (s *State) Pending(ctx context.Context) (bool, error) {
	n, err := s.old.CountUsers(ctx)
	if err != nil {
		return false, fmt.Errorf("move: count the old users: %w", err)
	}
	if n == 0 {
		return false, nil
	}
	rec, err := s.records.Recorded(ctx)
	if err != nil {
		return false, err
	}
	return !rec, nil
}

// oldUsers reads the old operators as the move maps them.
func oldUsers(ctx context.Context, src OldUsers) ([]OldUser, error) {
	us, err := src.ListUsers(ctx)
	if err != nil {
		return nil, fmt.Errorf("move: list the old users: %w", err)
	}
	out := make([]OldUser, 0, len(us))
	for _, u := range us {
		if u == nil {
			return nil, errors.New("move: the old users hold a nil user")
		}
		out = append(out, OldUser{Handle: u.ID, Name: u.Name, DisplayName: u.DisplayName, CreatedAt: u.CreatedAt})
	}
	return out, nil
}

// recordedNames adds to keep, for each account rows record and keep does
// not already hold, the new name its move row records.
func recordedNames(rows []Row, keep map[string]string) {
	for _, r := range rows {
		if _, ok := keep[r.AccountID]; !ok {
			keep[r.AccountID] = r.NewName
		}
	}
}

// kept is ms without those the removed-name list reports. An unreadable
// list is an error.
func kept(ctx context.Context, removed Removed, ms []Mapping) ([]Mapping, error) {
	out := make([]Mapping, 0, len(ms))
	for _, m := range ms {
		gone, err := removed.Removed(ctx, m.To, "")
		if err != nil {
			return nil, fmt.Errorf("move: read the removed-name list: %w", err)
		}
		if !gone {
			out = append(out, m)
		}
	}
	return out, nil
}

// AccountsLost reads C9's state: it holds when the realm has no person,
// old operators exist, a move is recorded, and at least one old operator is
// not on the removed-name list under the name its move row records. Each
// read error is returned.
func (s *State) AccountsLost(ctx context.Context) (bool, error) {
	people, err := s.persons.People(ctx)
	if err != nil {
		return false, fmt.Errorf("move: list the realm's persons: %w", err)
	}
	n, err := s.old.CountUsers(ctx)
	if err != nil {
		return false, fmt.Errorf("move: count the old users: %w", err)
	}
	rec, err := s.records.Recorded(ctx)
	if err != nil {
		return false, err
	}
	old, err := oldUsers(ctx, s.old)
	if err != nil {
		return false, err
	}
	rows, err := s.records.Rows(ctx)
	if err != nil {
		return false, err
	}
	keep := map[string]string{}
	recordedNames(rows, keep)
	ms, err := mapKeeping(old, nil, keep)
	if err != nil {
		return false, err
	}
	back, err := kept(ctx, s.removed, ms)
	if err != nil {
		return false, err
	}
	return len(people) == 0 && n > 0 && rec && len(back) > 0, nil
}
