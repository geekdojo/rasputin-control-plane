package accounts

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
)

// The console client's own roles (geekdojo/geekdojo-brain#1286): one client
// role on rasputin-console per role in the role table, named by its ID, which
// ConsoleRoleIntegrity keeps equal to the table.

// consoleRolesPath is the console client's roles collection.
func (u *Users) consoleRolesPath(ctx context.Context) (string, error) {
	cid, err := u.consoleClientID(ctx)
	if err != nil {
		return "", err
	}
	return u.realmPath() + "/clients/" + url.PathEscape(cid) + "/roles", nil
}

// ConsoleClientRoles is the names of the console client's roles.
func (u *Users) ConsoleClientRoles(ctx context.Context) ([]string, error) {
	p, err := u.consoleRolesPath(ctx)
	if err != nil {
		return nil, err
	}
	var roles []struct {
		Name string `json:"name"`
	}
	if _, err := u.d.Admin.Admin(ctx, http.MethodGet, p+"?briefRepresentation=true", nil, &roles); err != nil {
		return nil, fmt.Errorf("accounts: read the console client's roles: %w", err)
	}
	out := make([]string, 0, len(roles))
	for _, r := range roles {
		out = append(out, r.Name)
	}
	return out, nil
}

// CreateConsoleClientRole creates the console client role name. A role that
// already exists (409) counts as created.
func (u *Users) CreateConsoleClientRole(ctx context.Context, name string) error {
	if name == "" {
		return errors.New("accounts: no role name")
	}
	p, err := u.consoleRolesPath(ctx)
	if err != nil {
		return err
	}
	if _, err := u.d.Admin.Admin(ctx, http.MethodPost, p, map[string]any{"name": name}, nil); err != nil && !errors.Is(err, idclient.ErrConflict) {
		return fmt.Errorf("accounts: create a console client role: %w", err)
	}
	return nil
}

// DeleteConsoleClientRole deletes the console client role name. A role
// already gone (404) counts as deleted.
func (u *Users) DeleteConsoleClientRole(ctx context.Context, name string) error {
	if name == "" {
		return errors.New("accounts: no role name")
	}
	p, err := u.consoleRolesPath(ctx)
	if err != nil {
		return err
	}
	if _, err := u.d.Admin.Admin(ctx, http.MethodDelete, p+"/"+url.PathEscape(name), nil, nil); err != nil && !errors.Is(err, idclient.ErrNotFound) {
		return fmt.Errorf("accounts: delete a console client role: %w", err)
	}
	return nil
}
