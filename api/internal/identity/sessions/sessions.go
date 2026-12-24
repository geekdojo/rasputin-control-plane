// Package sessions ends a person's sessions at the identity service
// (geekdojo/geekdojo-brain#991, Identity 4.9): the one session-ending
// primitive. identity.revoke's online and offline steps and the accounts
// Access grant call it, Identity 4.10's password resets
// (geekdojo/geekdojo-brain#992) call EndAll, Identity 4.12's sign-out
// everywhere else (geekdojo/geekdojo-brain#994) calls EndAllExcept, and
// Identity 11.5's role edit (geekdojo/geekdojo-brain#1289) calls EndSAML.
//
// Nothing here logs. An error carries the Admin API's path, which names the
// account, so a caller logs only its status and kind.
package sessions

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
)

// Realm is the realm every account is in.
const Realm = "rasputin"

// clientPage is how many clients one read of the realm's clients asks for.
const clientPage = 100

// AdminCaller is the Admin API session (*idclient.Session).
type AdminCaller interface {
	Admin(ctx context.Context, method, path string, in, out any) (idclient.Response, error)
}

// Ender ends one person's identity sessions.
type Ender struct {
	Admin AdminCaller
}

func realmPath() string { return "/admin/realms/" + url.PathEscape(Realm) }

func userPath(sub string) string { return realmPath() + "/users/" + url.PathEscape(sub) }

// EndAll ends every online session of sub and sets the account's
// not-before, so no token issued before now refreshes: POST
// /users/{id}/logout. The identity service sends each relying party with a
// back-channel URL its logout token.
func (e Ender) EndAll(ctx context.Context, sub string) error {
	if sub == "" {
		return errors.New("sessions: end online sessions: no account id")
	}
	if _, err := e.Admin.Admin(ctx, http.MethodPost, userPath(sub)+"/logout", nil, nil); err != nil {
		return fmt.Errorf("sessions: end online sessions: %w", err)
	}
	return nil
}

// EndAllExcept ends every online session of sub but keep, the session the
// request came from (geekdojo/geekdojo-brain#994, "sign out everywhere
// else"): it lists the account's sessions (GET /users/{id}/sessions) and
// deletes each other one (DELETE /sessions/{sid}). It sets no not-before,
// since that would end keep too. A session gone by the time it is deleted
// counts as ended. It returns how many it ended.
func (e Ender) EndAllExcept(ctx context.Context, sub, keep string) (int, error) {
	if sub == "" || keep == "" {
		return 0, errors.New("sessions: end other sessions: no account id or no session to keep")
	}
	var found []struct {
		ID string `json:"id"`
	}
	if _, err := e.Admin.Admin(ctx, http.MethodGet, userPath(sub)+"/sessions", nil, &found); err != nil {
		return 0, fmt.Errorf("sessions: end other sessions: read: %w", err)
	}
	n := 0
	for _, s := range found {
		if s.ID == "" || s.ID == keep {
			continue
		}
		_, err := e.Admin.Admin(ctx, http.MethodDelete, realmPath()+"/sessions/"+url.PathEscape(s.ID), nil, nil)
		if err != nil && !errors.Is(err, idclient.ErrNotFound) {
			return n, fmt.Errorf("sessions: end other sessions: delete: %w", err)
		}
		n++
	}
	return n, nil
}

// EndOffline deletes every offline session of sub: for each client of the
// realm it reads the account's offline sessions there and deletes each one
// it has not deleted yet. It returns how many it deleted. A session another
// client's read already named, or one gone by the time it is deleted, is
// not counted twice.
func (e Ender) EndOffline(ctx context.Context, sub string) (int, error) {
	if sub == "" {
		return 0, errors.New("sessions: end offline sessions: no account id")
	}
	clients, err := e.clients(ctx)
	if err != nil {
		return 0, fmt.Errorf("sessions: end offline sessions: %w", err)
	}
	ended := map[string]bool{}
	for _, c := range clients {
		var found []struct {
			ID string `json:"id"`
		}
		if _, err := e.Admin.Admin(ctx, http.MethodGet, userPath(sub)+"/offline-sessions/"+url.PathEscape(c.ID), nil, &found); err != nil {
			return len(ended), fmt.Errorf("sessions: end offline sessions: read: %w", err)
		}
		for _, s := range found {
			if s.ID == "" || ended[s.ID] {
				continue
			}
			_, err := e.Admin.Admin(ctx, http.MethodDelete, realmPath()+"/sessions/"+url.PathEscape(s.ID)+"?isOffline=true", nil, nil)
			if err != nil && !errors.Is(err, idclient.ErrNotFound) {
				return len(ended), fmt.Errorf("sessions: end offline sessions: delete: %w", err)
			}
			ended[s.ID] = true
		}
	}
	return len(ended), nil
}

// EndSAML ends every online session of sub that holds a SAML client
// (geekdojo/geekdojo-brain#1289): it reads the realm's clients once, lists
// the account's sessions (GET /users/{id}/sessions, register row T270),
// and deletes (DELETE /sessions/{sid}) each one whose clients name the
// internal id of a client whose protocol is saml (T397). Ending a session
// ends every app signed in through it (T385). A session gone by the time it
// is deleted counts as ended. It returns how many it ended.
func (e Ender) EndSAML(ctx context.Context, sub string) (int, error) {
	if sub == "" {
		return 0, errors.New("sessions: end SAML sessions: no account id")
	}
	clients, err := e.clients(ctx)
	if err != nil {
		return 0, fmt.Errorf("sessions: end SAML sessions: %w", err)
	}
	saml := map[string]bool{}
	for _, c := range clients {
		if c.Protocol == "saml" {
			saml[c.ID] = true
		}
	}
	if len(saml) == 0 {
		return 0, nil
	}
	var found []struct {
		ID      string            `json:"id"`
		Clients map[string]string `json:"clients"`
	}
	if _, err := e.Admin.Admin(ctx, http.MethodGet, userPath(sub)+"/sessions", nil, &found); err != nil {
		return 0, fmt.Errorf("sessions: end SAML sessions: read: %w", err)
	}
	n := 0
	for _, s := range found {
		if s.ID == "" || !holdsAny(s.Clients, saml) {
			continue
		}
		_, err := e.Admin.Admin(ctx, http.MethodDelete, realmPath()+"/sessions/"+url.PathEscape(s.ID), nil, nil)
		if err != nil && !errors.Is(err, idclient.ErrNotFound) {
			return n, fmt.Errorf("sessions: end SAML sessions: delete: %w", err)
		}
		n++
	}
	return n, nil
}

// holdsAny reports whether a session's clients, keyed by internal id, name
// any of ids.
func holdsAny(clients map[string]string, ids map[string]bool) bool {
	for id := range clients {
		if ids[id] {
			return true
		}
	}
	return false
}

// client is one client of the realm as the endings read it: its internal
// id, its client id and its protocol. Nothing else is decoded, its secret
// never.
type client struct {
	ID       string `json:"id"`
	ClientID string `json:"clientId"`
	Protocol string `json:"protocol"`
}

// clients is every client in the realm that has an internal id, read a page
// at a time until a page comes back short.
func (e Ender) clients(ctx context.Context) ([]client, error) {
	var out []client
	for first := 0; ; first += clientPage {
		var page []client
		path := realmPath() + "/clients?first=" + strconv.Itoa(first) + "&max=" + strconv.Itoa(clientPage)
		if _, err := e.Admin.Admin(ctx, http.MethodGet, path, nil, &page); err != nil {
			return nil, fmt.Errorf("read the clients: %w", err)
		}
		for _, c := range page {
			if c.ID != "" {
				out = append(out, c)
			}
		}
		if len(page) < clientPage {
			return out, nil
		}
	}
}
