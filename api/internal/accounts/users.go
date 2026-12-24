package accounts

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/markers"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/removednames"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// AttrAppRole is the account attribute that holds a person's app access:
// "user" or "admin".
const AttrAppRole = "rasputin_app_role"

// AttrNetwork is the account attribute that holds a person's network
// grants: any of join and gear-read. An older release also stored the
// retired authz.RetiredNetworkLevel there, which the start sweep clears
// (ClearNetworkGrant, geekdojo/geekdojo-brain#1292).
const AttrNetwork = "rasputin_network"

// offlineAccess is the realm role that lets an app keep an offline session.
const offlineAccess = "offline_access"

// adminPage is how many administrators one read asks for. A page that
// comes back full is an error, never a truncated count.
const adminPage = 1000

// profileFields are the profile's own fields a user PUT carries back as
// read (markers.go does the same): a whole representation would also write
// back the required actions as read.
var profileFields = []string{"username", "email", "firstName", "lastName"}

// AppLevel is a level of app access.
type AppLevel string

// The levels of app access.
const (
	AppUser  AppLevel = "user"
	AppAdmin AppLevel = "admin"
)

// Admin is the Admin API session (*idclient.Session).
type Admin interface {
	Admin(ctx context.Context, method, path string, in, out any) (idclient.Response, error)
}

// UsersDeps are a Users' collaborators.
type UsersDeps struct {
	Admin Admin
	// Realm is the realm the accounts are in: rasputin.
	Realm string
	// ConsoleClient is the client whose roles are the console roles:
	// rasputin-console.
	ConsoleClient string
}

// Users is one person's account at the identity service.
type Users struct{ d UsersDeps }

// NewUsers checks d and returns Users. It does no I/O.
func NewUsers(d UsersDeps) (*Users, error) {
	switch {
	case d.Admin == nil:
		return nil, errors.New("accounts: UsersDeps.Admin is nil")
	case d.Realm == "" || d.ConsoleClient == "":
		return nil, errors.New("accounts: UsersDeps.Realm or ConsoleClient is empty")
	}
	return &Users{d: d}, nil
}

// Person is what Read returns about an account.
type Person struct {
	Username, Email string
	// DisplayName is the account's one name field (firstName).
	DisplayName string
	// ConfirmedEmail is the rasputin_email attribute, the address apps get.
	ConfirmedEmail string
	Enabled        bool
	// AppRole is the rasputin_app_role attribute, "" when absent.
	AppRole AppLevel
	// Network is the rasputin_network attribute's grants.
	Network []string
	// RequiredActions are the account's pending required actions.
	RequiredActions []string
	// RequireMFA is the account's "require a second step" setting
	// (flows.AttrRequireMFA, geekdojo/geekdojo-brain#1167).
	RequireMFA bool
}

func (u *Users) realmPath() string { return "/admin/realms/" + url.PathEscape(u.d.Realm) }

func (u *Users) userPath(sub string) string { return u.realmPath() + "/users/" + url.PathEscape(sub) }

// raw reads the account's representation. A missing account is an error
// wrapping idclient.ErrNotFound.
func (u *Users) raw(ctx context.Context, sub string) (map[string]any, error) {
	if sub == "" {
		return nil, errors.New("accounts: no account id")
	}
	var rep map[string]any
	if _, err := u.d.Admin.Admin(ctx, http.MethodGet, u.userPath(sub), nil, &rep); err != nil {
		return nil, fmt.Errorf("accounts: read the account: %w", err)
	}
	return rep, nil
}

// Read returns the account's sign-in name, email, enabled state and app
// access.
func (u *Users) Read(ctx context.Context, sub string) (Person, error) {
	rep, err := u.raw(ctx, sub)
	if err != nil {
		return Person{}, err
	}
	return personOf(rep), nil
}

// personOf is the Person a representation describes: Read's, and each of
// Directory's rows (geekdojo/geekdojo-brain#1020).
func personOf(rep map[string]any) Person {
	p := Person{}
	p.Username, _ = rep["username"].(string)
	p.Email, _ = rep["email"].(string)
	p.DisplayName, _ = rep["firstName"].(string)
	p.Enabled, _ = rep["enabled"].(bool)
	p.AppRole = appRoleOf(rep)
	p.Network = attrValues(rep, AttrNetwork)
	if vs := attrValues(rep, flows.AttrConfirmedEmail); len(vs) > 0 {
		p.ConfirmedEmail = vs[0]
	}
	p.RequireMFA = slices.Contains(attrValues(rep, flows.AttrRequireMFA), "true")
	ras, _ := rep["requiredActions"].([]any)
	for _, a := range ras {
		if s, ok := a.(string); ok && s != "" {
			p.RequiredActions = append(p.RequiredActions, s)
		}
	}
	return p
}

// appRoleOf is a representation's rasputin_app_role, "" when absent.
func appRoleOf(rep map[string]any) AppLevel {
	attrs, _ := rep["attributes"].(map[string]any)
	if vs, _ := attrs[AttrAppRole].([]any); len(vs) > 0 {
		s, _ := vs[0].(string)
		return AppLevel(s)
	}
	return ""
}

// attrValues is a representation's attribute name, its string values.
func attrValues(rep map[string]any, name string) []string {
	attrs, _ := rep["attributes"].(map[string]any)
	vs, _ := attrs[name].([]any)
	var out []string
	for _, v := range vs {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// write re-reads the account and writes back its profile fields and
// attributes as read, changed by edit. An admin-only attribute stored twice
// goes back with one value (markers.CollapseSingleValued), which the
// identity service would otherwise refuse (geekdojo/geekdojo-brain#994).
func (u *Users) write(ctx context.Context, sub string, edit func(body, attrs map[string]any)) error {
	return u.writeFrom(ctx, sub, func(_, body, attrs map[string]any) { edit(body, attrs) })
}

// writeFrom is write with edit also given the representation as read, for
// a change made from a field the PUT does not carry back.
func (u *Users) writeFrom(ctx context.Context, sub string, edit func(rep, body, attrs map[string]any)) error {
	rep, err := u.raw(ctx, sub)
	if err != nil {
		return err
	}
	attrs, _ := rep["attributes"].(map[string]any)
	if attrs == nil {
		attrs = map[string]any{}
	}
	markers.CollapseSingleValued(attrs)
	body := map[string]any{}
	for _, k := range profileFields {
		if v, ok := rep[k]; ok {
			body[k] = v
		}
	}
	edit(rep, body, attrs)
	body["attributes"] = attrs
	if _, err := u.d.Admin.Admin(ctx, http.MethodPut, u.userPath(sub), body, nil); err != nil {
		return fmt.Errorf("accounts: write the account: %w", err)
	}
	return nil
}

// SetEnabled enables or disables the account.
func (u *Users) SetEnabled(ctx context.Context, sub string, enabled bool) error {
	return u.write(ctx, sub, func(body, _ map[string]any) { body["enabled"] = enabled })
}

// SetAppRole sets the account's app access to level.
func (u *Users) SetAppRole(ctx context.Context, sub string, level AppLevel) error {
	return u.write(ctx, sub, func(_, attrs map[string]any) { attrs[AttrAppRole] = []any{string(level)} })
}

// RemoveAppRole removes the account's app access attribute.
func (u *Users) RemoveAppRole(ctx context.Context, sub string) error {
	return u.write(ctx, sub, func(_, attrs map[string]any) { delete(attrs, AttrAppRole) })
}

// ClearNetworkVerifier removes the account's network password verifier
// (geekdojo/geekdojo-brain#1043): the RADIUS decider turns a password off
// after 100 wrong attempts in a row. Every other attribute goes back as read.
func (u *Users) ClearNetworkVerifier(ctx context.Context, sub string) error {
	return u.write(ctx, sub, func(_, attrs map[string]any) { delete(attrs, flows.AttrNetworkVerifier) })
}

// SetNetworkVerifier writes v as the account's one network password
// verifier and reads it back: an account that does not then hold exactly v
// is ErrNotKept (geekdojo/geekdojo-brain#1044). The caller holds the
// accounts lock. Every other attribute goes back as read.
func (u *Users) SetNetworkVerifier(ctx context.Context, sub string, v secret.Value) error {
	phc := string(v.Reveal())
	if err := u.write(ctx, sub, func(_, attrs map[string]any) { attrs[flows.AttrNetworkVerifier] = []any{phc} }); err != nil {
		return err
	}
	rep, err := u.raw(ctx, sub)
	if err != nil {
		return fmt.Errorf("accounts: read the change back: %w", err)
	}
	if got := attrValues(rep, flows.AttrNetworkVerifier); len(got) != 1 || got[0] != phc {
		return ErrNotKept
	}
	return nil
}

// EditNetworkDevices replaces the account's device certificate records
// with edit's result over them as read, and reads them back: an account
// that does not then hold exactly that list is ErrNotKept. An empty result
// removes the attribute (geekdojo/geekdojo-brain#1044). The caller holds
// the accounts lock.
func (u *Users) EditNetworkDevices(ctx context.Context, sub string, edit func([]string) []string) error {
	var want []string
	err := u.write(ctx, sub, func(_, attrs map[string]any) {
		want = edit(attrValues(map[string]any{"attributes": attrs}, flows.AttrNetworkDevices))
		if len(want) == 0 {
			delete(attrs, flows.AttrNetworkDevices)
			return
		}
		vs := make([]any, 0, len(want))
		for _, d := range want {
			vs = append(vs, d)
		}
		attrs[flows.AttrNetworkDevices] = vs
	})
	if err != nil {
		return err
	}
	rep, err := u.raw(ctx, sub)
	if err != nil {
		return fmt.Errorf("accounts: read the change back: %w", err)
	}
	if !sameSet(attrValues(rep, flows.AttrNetworkDevices), want) {
		return ErrNotKept
	}
	return nil
}

// realmRoles is the account's realm role mappings, by name.
func (u *Users) holdsOffline(ctx context.Context, sub string) (bool, error) {
	var roles []struct {
		Name string `json:"name"`
	}
	if _, err := u.d.Admin.Admin(ctx, http.MethodGet, u.userPath(sub)+"/role-mappings/realm", nil, &roles); err != nil {
		return false, fmt.Errorf("accounts: read the account's realm roles: %w", err)
	}
	return slices.ContainsFunc(roles, func(r struct {
		Name string `json:"name"`
	}) bool {
		return r.Name == offlineAccess
	}), nil
}

// offlineRole is the offline_access realm role's representation, read by
// name.
func (u *Users) offlineRole(ctx context.Context) (map[string]any, error) {
	var rep map[string]any
	if _, err := u.d.Admin.Admin(ctx, http.MethodGet, u.realmPath()+"/roles/"+offlineAccess, nil, &rep); err != nil {
		return nil, fmt.Errorf("accounts: read the %s role: %w", offlineAccess, err)
	}
	return rep, nil
}

// AddOfflineAccess gives the account the offline_access realm role, unless
// it already holds it. It reports whether it gave it.
func (u *Users) AddOfflineAccess(ctx context.Context, sub string) (bool, error) {
	return u.offline(ctx, sub, true)
}

// RemoveOfflineAccess takes the offline_access realm role from the
// account, when it holds it. It reports whether it took it.
func (u *Users) RemoveOfflineAccess(ctx context.Context, sub string) (bool, error) {
	return u.offline(ctx, sub, false)
}

func (u *Users) offline(ctx context.Context, sub string, add bool) (bool, error) {
	held, err := u.holdsOffline(ctx, sub)
	if err != nil || held == add {
		return false, err
	}
	role, err := u.offlineRole(ctx)
	if err != nil {
		return false, err
	}
	method := http.MethodDelete
	if add {
		method = http.MethodPost
	}
	if _, err := u.d.Admin.Admin(ctx, method, u.userPath(sub)+"/role-mappings/realm", []any{role}, nil); err != nil {
		return false, fmt.Errorf("accounts: change the account's %s role: %w", offlineAccess, err)
	}
	return true, nil
}

// Delete deletes the account. An account already gone counts as deleted.
func (u *Users) Delete(ctx context.Context, sub string) error {
	if sub == "" {
		return errors.New("accounts: no account id")
	}
	if _, err := u.d.Admin.Admin(ctx, http.MethodDelete, u.userPath(sub), nil, nil); err != nil && !errors.Is(err, idclient.ErrNotFound) {
		return fmt.Errorf("accounts: delete the account: %w", err)
	}
	return nil
}

// consoleClientID is the console client's internal id.
func (u *Users) consoleClientID(ctx context.Context) (string, error) {
	var clients []struct {
		ID string `json:"id"`
	}
	if _, err := u.d.Admin.Admin(ctx, http.MethodGet, u.realmPath()+"/clients?clientId="+url.QueryEscape(u.d.ConsoleClient), nil, &clients); err != nil {
		return "", fmt.Errorf("accounts: read the console client: %w", err)
	}
	if len(clients) != 1 || clients[0].ID == "" {
		return "", fmt.Errorf("accounts: %d console clients", len(clients))
	}
	return clients[0].ID, nil
}

// ConsoleRoles is the account's console roles, composites included.
func (u *Users) ConsoleRoles(ctx context.Context, sub string) ([]string, error) {
	id, err := u.consoleClientID(ctx)
	if err != nil {
		return nil, err
	}
	var roles []struct {
		Name string `json:"name"`
	}
	if _, err := u.d.Admin.Admin(ctx, http.MethodGet, u.userPath(sub)+"/role-mappings/clients/"+url.PathEscape(id)+"/composite", nil, &roles); err != nil {
		return nil, fmt.Errorf("accounts: read the account's console roles: %w", err)
	}
	out := make([]string, 0, len(roles))
	for _, r := range roles {
		out = append(out, r.Name)
	}
	return out, nil
}

// EnabledAdmins is the enabled accounts holding the console's admin role,
// directly or through any group (geekdojo/geekdojo-brain#1194, #1195), each
// once: Administrators filtered to the enabled ones.
func (u *Users) EnabledAdmins(ctx context.Context) ([]string, error) {
	all, err := u.Administrators(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, a := range all {
		if a.Enabled {
			out = append(out, a.ID)
		}
	}
	return out, nil
}

// Administrators is every account holding the console's admin role,
// enabled or not, each once, with its id, sign-in name and enabled state:
// its direct holders (the role's users read lists no group member,
// register row T299) and the direct members (T300) of every group whose
// console roles hold admin (T298), through groupHolders. A page that comes
// back full, or a holder with no id, is an error, never a short list.
func (u *Users) Administrators(ctx context.Context) ([]Account, error) {
	direct, err := u.directAdministrators(ctx)
	if err != nil {
		return nil, err
	}
	through, err := u.groupHolders(ctx, authz.HoldsAdministrator)
	if err != nil {
		return nil, err
	}
	return onceEach(direct, through), nil
}

// onceEach is the accounts in lists, in order, each id once.
func onceEach(lists ...[]Account) []Account {
	var out []Account
	seen := map[string]bool{}
	for _, l := range lists {
		for _, a := range l {
			if !seen[a.ID] {
				seen[a.ID] = true
				out = append(out, a)
			}
		}
	}
	return out
}

// groupHolders is the one group expansion (F-1195-15): the direct members
// of every group RoleGroups lists whose roles match, each once, enabled or
// not. A group gone between its reads is skipped; any other read that fails
// is an error.
func (u *Users) groupHolders(ctx context.Context, match func(roles []string) bool) ([]Account, error) {
	groups, err := u.RoleGroups(ctx)
	if err != nil {
		return nil, err
	}
	var lists [][]Account
	for _, g := range groups {
		if !match(g.Roles) {
			continue
		}
		members, err := u.groupMemberAccounts(ctx, g.ID)
		if err != nil {
			return nil, err
		}
		lists = append(lists, members)
	}
	return onceEach(lists...), nil
}

// directAdministrators is every account holding the console's admin role
// directly, as Administrators describes.
func (u *Users) directAdministrators(ctx context.Context) ([]Account, error) {
	id, err := u.consoleClientID(ctx)
	if err != nil {
		return nil, err
	}
	var reps []map[string]any
	path := u.realmPath() + "/clients/" + url.PathEscape(id) + "/roles/admin/users?briefRepresentation=false&first=0&max=" + strconv.Itoa(adminPage)
	if _, err := u.d.Admin.Admin(ctx, http.MethodGet, path, nil, &reps); err != nil {
		return nil, fmt.Errorf("accounts: read the administrators: %w", err)
	}
	if len(reps) >= adminPage {
		return nil, fmt.Errorf("accounts: the administrators fill a page of %d, so the count would be short", adminPage)
	}
	out := make([]Account, 0, len(reps))
	for _, rep := range reps {
		a := Account{}
		a.ID, _ = rep["id"].(string)
		if a.ID == "" {
			return nil, errors.New("accounts: an administrator has no id")
		}
		a.Username, _ = rep["username"].(string)
		a.Enabled, _ = rep["enabled"].(bool)
		out = append(out, a)
	}
	return out, nil
}

// Account is one person in the realm as People lists them.
type Account struct {
	ID string
	// Username is the sign-in name.
	Username string
	Enabled  bool
	// Created is the identity service's createdTimestamp, unix milliseconds.
	Created int64
	// AppRole is the rasputin_app_role attribute, "" when absent.
	AppRole AppLevel
	// Email is the account's email in removednames.Normal form, "" when
	// absent.
	Email string
}

// peoplePage is how many accounts one People read asks for. A page that
// comes back full is an error, never a truncated list.
const peoplePage = 1000

// People lists every person in the realm, with each one's enabled state,
// createdTimestamp and app access. The listing is unfiltered (first, max
// and briefRepresentation only): any search parameter changes which
// accounts Keycloak returns, and the unfiltered listing carries
// createdTimestamp and leaves service accounts out (register row T250). A
// full page, or an account with no id, is an error.
func (u *Users) People(ctx context.Context) ([]Account, error) {
	reps, err := u.listed(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Account, 0, len(reps))
	for _, rep := range reps {
		id, _ := rep["id"].(string)
		a := Account{ID: id, AppRole: appRoleOf(rep)}
		a.Username, _ = rep["username"].(string)
		a.Enabled, _ = rep["enabled"].(bool)
		email, _ := rep["email"].(string)
		a.Email = removednames.Normal(email)
		if ts, ok := rep["createdTimestamp"].(float64); ok {
			a.Created = int64(ts)
		}
		out = append(out, a)
	}
	return out, nil
}

// listed is every account's representation, attributes included, from the
// unfiltered listing People describes. A full page, or an account with no
// id, is an error.
func (u *Users) listed(ctx context.Context) ([]map[string]any, error) {
	var reps []map[string]any
	path := u.realmPath() + "/users?briefRepresentation=false&first=0&max=" + strconv.Itoa(peoplePage)
	if _, err := u.d.Admin.Admin(ctx, http.MethodGet, path, nil, &reps); err != nil {
		return nil, fmt.Errorf("accounts: list the accounts: %w", err)
	}
	if len(reps) >= peoplePage {
		return nil, fmt.Errorf("accounts: the accounts fill a page of %d, so the list would be short", peoplePage)
	}
	for _, rep := range reps {
		if id, _ := rep["id"].(string); id == "" {
			return nil, errors.New("accounts: an account in the list has no id")
		}
	}
	return reps, nil
}

// ConsoleRoleHolders is the ids of every account holding any console role:
// a direct mapping of any of the console client's roles, or membership of a
// group whose role list is not empty, built-in or custom alike
// (geekdojo/geekdojo-brain#1288, row A16), so the waiting list, its count
// and the sign-up cap agree (F-1195-02). It reads no role table: holding
// any role means not waiting. A full page of any role's holders, or any
// failed read, is an error.
func (u *Users) ConsoleRoleHolders(ctx context.Context) (map[string]bool, error) {
	roles, err := u.OwnRolesByAccount(ctx)
	if err != nil {
		return nil, err
	}
	through, err := u.groupHolders(ctx, func(roles []string) bool { return len(roles) > 0 })
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(roles)+len(through))
	for sub := range roles {
		out[sub] = true
	}
	for _, a := range through {
		out[a.ID] = true
	}
	return out, nil
}

// OwnRolesByAccount is every account holding one of the console client's
// roles directly, by id, with each role it holds that way as a RoleSet
// (geekdojo/geekdojo-brain#1288): every role the console client has, the
// custom ones included, and each role's direct users (T299). A failed read,
// a full page of any role's holders, or a holder with no id, is an error,
// never a short list.
func (u *Users) OwnRolesByAccount(ctx context.Context) (map[string][]string, error) {
	names, err := u.ConsoleClientRoles(ctx)
	if err != nil {
		return nil, err
	}
	id, err := u.consoleClientID(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for _, role := range names {
		var users []struct {
			ID string `json:"id"`
		}
		path := u.realmPath() + "/clients/" + url.PathEscape(id) + "/roles/" + url.PathEscape(role) +
			"/users?briefRepresentation=true&first=0&max=" + strconv.Itoa(adminPage)
		if _, err := u.d.Admin.Admin(ctx, http.MethodGet, path, nil, &users); err != nil {
			return nil, fmt.Errorf("accounts: read the %s role's holders: %w", role, err)
		}
		if len(users) >= adminPage {
			return nil, fmt.Errorf("accounts: the %s role's holders fill a page of %d", role, adminPage)
		}
		for _, x := range users {
			if x.ID == "" {
				return nil, fmt.Errorf("accounts: a %s role holder has no id", role)
			}
			out[x.ID] = append(out[x.ID], role)
		}
	}
	for sub, rs := range out {
		out[sub] = authz.RoleSet(rs)
	}
	return out, nil
}

// EmailInUse reports whether an account holds email, compared in the one
// normal form removednames.Normal gives over the People listing (register
// row T252). The address is never put in a request: the identity client
// logs a failed call's path, and the address typed at sign-up is the
// personal data of someone with no account (LOG-SECRETS, F-990-09). An
// empty email is in use by no one.
func (u *Users) EmailInUse(ctx context.Context, email string) (bool, error) {
	n := removednames.Normal(email)
	if n == "" {
		return false, nil
	}
	all, err := u.People(ctx)
	if err != nil {
		return false, fmt.Errorf("accounts: look the email up: %w", err)
	}
	for _, a := range all {
		if a.Email == n {
			return true, nil
		}
	}
	return false, nil
}

// Credential is one of an account's credentials: its id, its type, and
// the identity service's credentialData, a JSON string (the recovery codes'
// remaining and total count, geekdojo/geekdojo-brain#1020). It is never
// sent to a browser or a log. UserLabel is the name the person gave it and
// CreatedDate when it was stored, unix milliseconds: Profile's list
// (geekdojo/geekdojo-brain#319).
type Credential struct {
	ID             string `json:"id"`
	Type           string `json:"type"`
	CredentialData string `json:"credentialData"`
	UserLabel      string `json:"userLabel"`
	CreatedDate    int64  `json:"createdDate"`
}

// CredentialList is the account's credentials, each with its id.
func (u *Users) CredentialList(ctx context.Context, sub string) ([]Credential, error) {
	if sub == "" {
		return nil, errors.New("accounts: no account id")
	}
	var creds []Credential
	if _, err := u.d.Admin.Admin(ctx, http.MethodGet, u.userPath(sub)+"/credentials", nil, &creds); err != nil {
		return nil, fmt.Errorf("accounts: read the account's credentials: %w", err)
	}
	return creds, nil
}

// Credentials is the types of the account's credentials.
func (u *Users) Credentials(ctx context.Context, sub string) ([]string, error) {
	creds, err := u.CredentialList(ctx, sub)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(creds))
	for _, c := range creds {
		out = append(out, c.Type)
	}
	return out, nil
}

// AddConsoleRole gives the account the console role role, built-in or
// custom (geekdojo/geekdojo-brain#1287); a name the console client lacks
// fails at its lookup, with nothing given.
func (u *Users) AddConsoleRole(ctx context.Context, sub, role string) error {
	if sub == "" || role == "" {
		return errors.New("accounts: no account id or role")
	}
	id, err := u.consoleClientID(ctx)
	if err != nil {
		return err
	}
	rep, err := u.consoleRole(ctx, id, role)
	if err != nil {
		return err
	}
	if _, err := u.d.Admin.Admin(ctx, http.MethodPost, u.userPath(sub)+"/role-mappings/clients/"+url.PathEscape(id), []any{rep}, nil); err != nil {
		return fmt.Errorf("accounts: give the account the %s role: %w", role, err)
	}
	return nil
}

// consoleRole is the console role role's representation, read by name on
// the console client clientID.
func (u *Users) consoleRole(ctx context.Context, clientID, role string) (map[string]any, error) {
	var rep map[string]any
	if _, err := u.d.Admin.Admin(ctx, http.MethodGet, u.realmPath()+"/clients/"+url.PathEscape(clientID)+"/roles/"+url.PathEscape(role), nil, &rep); err != nil {
		return nil, fmt.Errorf("accounts: read the %s role: %w", role, err)
	}
	return rep, nil
}

// Listed is one account as Directory lists it: its id, its createdTimestamp
// and the Person its representation describes (personOf).
type Listed struct {
	ID      string
	Created int64
	Person
}

// Directory lists every account with its display name and email as stored,
// for the Accounts page (geekdojo/geekdojo-brain#1020), from the same
// unfiltered listing People reads. A full page, or an account with no id,
// is an error.
func (u *Users) Directory(ctx context.Context) ([]Listed, error) {
	reps, err := u.listed(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Listed, 0, len(reps))
	for _, rep := range reps {
		l := Listed{Person: personOf(rep)}
		l.ID, _ = rep["id"].(string)
		if ts, ok := rep["createdTimestamp"].(float64); ok {
			l.Created = int64(ts)
		}
		out = append(out, l)
	}
	return out, nil
}

// Locked reports whether the identity service's attack detection holds the
// account, by a temporary lockout or the permanent backstop: the
// brute-force record's disabled field (register row T292).
func (u *Users) Locked(ctx context.Context, sub string) (bool, error) {
	if sub == "" {
		return false, errors.New("accounts: no account id")
	}
	var rec struct {
		Disabled bool `json:"disabled"`
	}
	if _, err := u.d.Admin.Admin(ctx, http.MethodGet, u.realmPath()+"/attack-detection/brute-force/users/"+url.PathEscape(sub), nil, &rec); err != nil {
		return false, fmt.Errorf("accounts: read the account's lock: %w", err)
	}
	return rec.Disabled, nil
}

// LastSignIn is the time of the account's newest stored LOGIN event, unix
// milliseconds, 0 when none is stored (register row T293).
func (u *Users) LastSignIn(ctx context.Context, sub string) (int64, error) {
	if sub == "" {
		return 0, errors.New("accounts: no account id")
	}
	var evs []struct {
		Time int64 `json:"time"`
	}
	path := u.realmPath() + "/events?user=" + url.QueryEscape(sub) + "&type=LOGIN&first=0&max=1"
	if _, err := u.d.Admin.Admin(ctx, http.MethodGet, path, nil, &evs); err != nil {
		return 0, fmt.Errorf("accounts: read the account's last sign-in: %w", err)
	}
	if len(evs) == 0 {
		return 0, nil
	}
	return evs[0].Time, nil
}
