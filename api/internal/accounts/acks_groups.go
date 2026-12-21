package accounts

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"

	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
)

// Deleting a group that has members is confirmed by the server on every
// path (geekdojo/geekdojo-brain#1021; ui.md §2.2-2.3): the consequence
// sentence says how many people the group holds, and the token is bound to
// who they are, so a change of membership asks again.

// GroupMembersReader reads a group's members (*Users).
type GroupMembersReader interface {
	GroupMembers(ctx context.Context, id string) ([]string, error)
}

// groupSentence is the consequence of deleting a group of n members
// (ERR-MESSAGE: one person, n people).
func groupSentence(n int) string {
	if n == 1 {
		return "1 person is in this group. Deleting it takes them out of it."
	}
	return strconv.Itoa(n) + " people are in this group. Deleting it takes them out of it."
}

// confirmGroup decides delete_group's acknowledgement: none for a group
// with no members or one already gone; otherwise groupSentence and a token
// over the group and its members' ids, unless token is that token. A failed
// read, or no reader, is an error wrapping ErrIdentityUnavailable
// (ERR-CLOSED).
func (a *Acks) confirmGroup(ctx context.Context, spec []byte, token string) (*Confirmation, error) {
	var s struct {
		GroupID string `json:"groupId"`
	}
	if err := json.Unmarshal(spec, &s); err != nil {
		return nil, fmt.Errorf("accounts: acknowledgement: the spec: %w", err)
	}
	if a.d.Groups == nil {
		return nil, fmt.Errorf("%w: acknowledgement: no reader of a group's members", ErrIdentityUnavailable)
	}
	members, err := a.d.Groups.GroupMembers(ctx, s.GroupID)
	if err != nil {
		return nil, fmt.Errorf("%w: acknowledgement: %w", ErrIdentityUnavailable, err)
	}
	if len(members) == 0 {
		return nil, nil
	}
	ids := slices.Sorted(slices.Values(members))
	want := stateToken(append([]string{KindDeleteGroup, s.GroupID}, ids...)...)
	if token != "" && subtle.ConstantTimeCompare([]byte(token), []byte(want)) == 1 {
		return nil, nil
	}
	return &Confirmation{Sentence: groupSentence(len(ids)), Token: want}, nil
}

// GroupMembers is the ids of the group's direct members; none for a group
// that doesn't exist. A full page is an error, never a short list.
func (u *Users) GroupMembers(ctx context.Context, id string) ([]string, error) {
	ms, err := u.groupMemberAccounts(ctx, id)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ms))
	for _, m := range ms {
		out = append(out, m.ID)
	}
	return out, nil
}

// groupMemberAccounts is the group's direct members, each with its id,
// sign-in name and enabled state (the full representation, register row
// T300); none for a group that doesn't exist. A full page, or a member with
// no id, is an error, never a short list.
func (u *Users) groupMemberAccounts(ctx context.Context, id string) ([]Account, error) {
	if id == "" {
		return nil, errors.New("accounts: no group id")
	}
	var ms []struct {
		ID       string `json:"id"`
		Username string `json:"username"`
		Enabled  bool   `json:"enabled"`
	}
	path := u.realmPath() + "/groups/" + url.PathEscape(id) + "/members?briefRepresentation=false&first=0&max=" + strconv.Itoa(groupPage)
	_, err := u.d.Admin.Admin(ctx, http.MethodGet, path, nil, &ms)
	switch {
	case errors.Is(err, idclient.ErrNotFound):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("accounts: read the group's members: %w", err)
	case len(ms) >= groupPage:
		return nil, fmt.Errorf("accounts: the group's members fill a page of %d", groupPage)
	}
	out := make([]Account, 0, len(ms))
	for _, m := range ms {
		if m.ID == "" {
			return nil, errors.New("accounts: a group member has no id")
		}
		out = append(out, Account{ID: m.ID, Username: m.Username, Enabled: m.Enabled})
	}
	return out, nil
}
