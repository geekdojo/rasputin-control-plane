package accounts

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
)

// dirUsers is DirectoryUsers and WaitingPeople over one set of facts, so
// Directory and Waiting.Count read the same accounts.
type dirUsers struct {
	people []Listed
	roles  map[string][]string
	groups map[string][]string
	// rgroups are the groups with their roles (RoleGroups).
	rgroups []Group
	locked  map[string]bool
	creds   map[string][]Credential
	last    map[string]int64
	fail    string
	// credCalls counts CredentialList calls by account.
	credCalls map[string]int
}

func (u *dirUsers) err(cause string) error {
	if u.fail == cause {
		return errors.New("down")
	}
	return nil
}

func (u *dirUsers) Directory(context.Context) ([]Listed, error) { return u.people, u.err("list") }
func (u *dirUsers) OwnRolesByAccount(context.Context) (map[string][]string, error) {
	return u.roles, u.err("roles")
}
func (u *dirUsers) RoleGroups(context.Context) ([]Group, error) {
	return u.rgroups, u.err("group_roles")
}
func (u *dirUsers) GroupIDs(_ context.Context, sub string) ([]string, error) {
	return u.groups[sub], u.err("groups")
}
func (u *dirUsers) Locked(_ context.Context, sub string) (bool, error) {
	return u.locked[sub], u.err("locked")
}
func (u *dirUsers) CredentialList(_ context.Context, sub string) ([]Credential, error) {
	u.credCalls[sub]++
	return u.creds[sub], u.err("credentials")
}
func (u *dirUsers) LastSignIn(_ context.Context, sub string) (int64, error) {
	return u.last[sub], u.err("events")
}

func (u *dirUsers) People(context.Context) ([]Account, error) {
	var out []Account
	for _, p := range u.people {
		out = append(out, Account{ID: p.ID, Username: p.Username, Enabled: p.Enabled, AppRole: p.AppRole})
	}
	return out, nil
}

func (u *dirUsers) ConsoleRoleHolders(context.Context) (map[string]bool, error) {
	out := map[string]bool{}
	for s, rs := range u.roles {
		if len(rs) > 0 {
			out[s] = true
		}
	}
	// Users.ConsoleRoleHolders' group rule: a member of a group whose role
	// list is not empty (geekdojo/geekdojo-brain#1288).
	for s, ids := range u.groups {
		for _, g := range u.rgroups {
			if slices.Contains(ids, g.ID) && len(g.Roles) > 0 {
				out[s] = true
			}
		}
	}
	return out, nil
}

type listDes struct {
	ds  []Designation
	err error
}

func (d listDes) List(context.Context) ([]Designation, error) { return d.ds, d.err }

func codesData(rem, tot int) string {
	b, _ := json.Marshal(map[string]any{"hashIterations": 1, "algorithm": "RS512", "remainingCodes": rem, "totalCodes": tot})
	return string(b)
}

func dirFixture() (*dirUsers, listDes) {
	p := func(id string, enabled bool, app AppLevel) Listed {
		return Listed{ID: id, Person: Person{Username: id + "-name", DisplayName: strings.ToUpper(id), Email: id + "@example.invalid",
			Enabled: enabled, AppRole: app}}
	}
	conf := p("apps", true, AppUser)
	conf.ConfirmedEmail = "apps@example.invalid"
	low := p("low", true, AppUser)
	low.RequireMFA = true
	u := &dirUsers{
		people: []Listed{p("holder", true, ""), conf, p("waiter", true, ""), p("designee", true, ""), p("locked", true, AppUser),
			p("creds", true, AppUser), low, p("off", false, "")},
		roles:  map[string][]string{"holder": {"operator"}, "locked": {"viewer"}},
		groups: map[string][]string{"holder": {"g1", "g2"}},
		locked: map[string]bool{"locked": true},
		creds: map[string][]Credential{
			"creds": {{Type: "password"}, {Type: "webauthn-passwordless"}, {Type: "otp"}, {Type: "recovery-authn-codes", CredentialData: codesData(3, 10)}},
			"low":   {{Type: "password"}, {Type: "recovery-authn-codes", CredentialData: codesData(2, 10)}},
		},
		last:      map[string]int64{"holder": 1700000000000},
		credCalls: map[string]int{},
	}
	return u, listDes{ds: []Designation{{Sub: "designee", ConsoleRole: "admin", Reason: ReasonPrivileged}}}
}

// TC-1020-15: Directory.List's facts, with Waiting.Count agreeing on the
// same fakes, and one credentials call per person.
func TestDirectory_TC1020_15_Facts(t *testing.T) {
	u, des := dirFixture()
	d, err := NewDirectory(DirectoryDeps{Users: u, Designations: des})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := d.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]PersonRow{}
	for _, r := range rows {
		by[r.ID] = r
	}
	if !slices.IsSortedFunc(rows, func(a, b PersonRow) int { return strings.Compare(a.Username, b.Username) }) {
		t.Error("the rows are not sorted by sign-in name")
	}
	h := by["holder"]
	if h.Role != "operator" || !slices.Equal(h.GroupIDs, []string{"g1", "g2"}) || h.Waiting || h.LastSignIn != 1700000000000 ||
		h.DisplayName != "HOLDER" || h.Email != "holder@example.invalid" || h.EmailConfirmed {
		t.Errorf("the role holder: %+v", h)
	}
	if a := by["apps"]; a.AppAccess != "user" || a.Waiting || !a.EmailConfirmed || a.GroupIDs == nil || a.LastSignIn != 0 {
		t.Errorf("the app user: %+v", a)
	}
	if w := by["waiter"]; !w.Waiting || w.Designated != nil {
		t.Errorf("the waiting account: %+v", w)
	}
	if x := by["designee"]; x.Designated == nil || x.Designated.Role != "admin" || x.Waiting || x.Role != "" {
		t.Errorf("the designated account: %+v", x)
	}
	if l := by["locked"]; !l.Locked {
		t.Errorf("the locked account: %+v", l)
	}
	if c := by["creds"]; !slices.Equal(c.SignIn, []string{SignInPassword, SignInPasskey, SignInOTP, SignInRecoveryCodes}) ||
		c.Codes == nil || *c.Codes != (Codes{Remaining: 3, Total: 10}) || c.CodesLow {
		t.Errorf("3 of 10 codes: %+v", c)
	}
	if l := by["low"]; l.Codes == nil || l.Codes.Remaining != 2 || !l.CodesLow {
		t.Errorf("2 of 10 codes: %+v", l)
	}
	if o := by["off"]; o.Enabled || o.Waiting {
		t.Errorf("the turned-off account: %+v", o)
	}
	for _, r := range rows {
		if u.credCalls[r.ID] != 1 {
			t.Errorf("%s: %d credentials calls, want 1", r.ID, u.credCalls[r.ID])
		}
	}
	w, err := NewWaiting(u, des)
	if err != nil {
		t.Fatal(err)
	}
	n, err := w.Count(t.Context())
	waiting := 0
	for _, r := range rows {
		if r.Waiting {
			waiting++
		}
	}
	if err != nil || n != waiting || n != 1 {
		t.Errorf("Count = %d, %v; the rows hold %d waiting", n, err, waiting)
	}
	// The creator's spelling of the counts is taken too; data that doesn't
	// parse holds no count.
	if c := CodesOf(`{"remaining":4,"total":12}`); c == nil || *c != (Codes{Remaining: 4, Total: 12}) {
		t.Errorf("CodesOf(remaining, total) = %+v", c)
	}
	if CodesOf(`not json`) != nil || CodesOf(`{}`) != nil {
		t.Error("codesOf read a count from nothing")
	}
}

// codesFixture is TC-330-02's accounts, each holding recovery codes: an
// opted-in administrator, operator, app administrator and household member
// with 2 of 12 left; an opted-out administrator and household member with 2
// of 12; an opted-in operator with 3 of 12.
func codesFixture() *dirUsers {
	p := func(id string, mfa bool, app AppLevel) Listed {
		return Listed{ID: id, Person: Person{Username: id, Enabled: true, AppRole: app, RequireMFA: mfa}}
	}
	u := &dirUsers{
		people: []Listed{p("on-admin", true, ""), p("on-operator", true, ""), p("on-appadmin", true, AppAdmin), p("on-household", true, ""),
			p("off-admin", false, ""), p("off-household", false, ""), p("on-plenty", true, "")},
		roles:     map[string][]string{"on-admin": {"admin"}, "on-operator": {"operator"}, "off-admin": {"admin"}, "on-plenty": {"operator"}},
		creds:     map[string][]Credential{},
		credCalls: map[string]int{},
	}
	for _, x := range u.people {
		u.creds[x.ID] = []Credential{{Type: "password"}, {Type: "recovery-authn-codes", CredentialData: codesData(2, 12)}}
	}
	u.creds["on-plenty"] = []Credential{{Type: "recovery-authn-codes", CredentialData: codesData(3, 12)}}
	return u
}

func listByID(t *testing.T, d *Directory) map[string]PersonRow {
	t.Helper()
	rows, err := d.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]PersonRow{}
	for _, r := range rows {
		by[r.ID] = r
	}
	return by
}

// TC-330-02: CODES RUNNING LOW rises for every opted-in role with 2 left,
// never for an opted-out account or one with 3 left; the count stays on
// every row.
func TestDirectory_TC330_02_CodesLowByRequireMFA(t *testing.T) {
	u := codesFixture()
	d, err := NewDirectory(DirectoryDeps{Users: u, Designations: listDes{}})
	if err != nil {
		t.Fatal(err)
	}
	by := listByID(t, d)
	want := map[string]bool{"on-admin": true, "on-operator": true, "on-appadmin": true, "on-household": true,
		"off-admin": false, "off-household": false, "on-plenty": false}
	for id, low := range want {
		r := by[id]
		if r.CodesLow != low {
			t.Errorf("%s: CodesLow = %v, want %v", id, r.CodesLow, low)
		}
		rem := 2
		if id == "on-plenty" {
			rem = 3
		}
		if r.Codes == nil || *r.Codes != (Codes{Remaining: rem, Total: 12}) {
			t.Errorf("%s: Codes = %+v", id, r.Codes)
		}
	}
}

// TC-330-03: the state clears on the next read after new codes, with no
// clock.
func TestDirectory_TC330_03_ClearsOnRead(t *testing.T) {
	u := codesFixture()
	d, err := NewDirectory(DirectoryDeps{Users: u, Designations: listDes{}})
	if err != nil {
		t.Fatal(err)
	}
	if !listByID(t, d)["on-admin"].CodesLow {
		t.Fatal("the opted-in administrator with 2 left does not read CodesLow")
	}
	u.creds["on-admin"] = []Credential{{Type: "recovery-authn-codes", CredentialData: codesData(12, 12)}}
	if listByID(t, d)["on-admin"].CodesLow {
		t.Error("CodesLow still holds after new codes")
	}
}

// TC-1020-16 (the service's part): any one read that fails is a
// *ReadError with its fixed cause, and no rows.
func TestDirectory_TC1020_16_FailsClosed(t *testing.T) {
	for _, cause := range []string{"list", "roles", "groups", "locked", "credentials", "events"} {
		u, des := dirFixture()
		u.fail = cause
		d, _ := NewDirectory(DirectoryDeps{Users: u, Designations: des})
		rows, err := d.List(t.Context())
		var re *ReadError
		if !errors.As(err, &re) || re.Cause != cause || rows != nil || !strings.Contains(err.Error(), cause) || errors.Unwrap(err) == nil {
			t.Errorf("%s: %v, %d rows", cause, err, len(rows))
		}
	}
	u, _ := dirFixture()
	d, _ := NewDirectory(DirectoryDeps{Users: u, Designations: listDes{err: errors.New("down")}})
	if _, err := d.List(t.Context()); err == nil {
		t.Error("a designations read that fails was not an error")
	}
	if _, err := NewDirectory(DirectoryDeps{}); err == nil {
		t.Error("NewDirectory accepted no collaborators")
	}
}

// pathAdmin answers each GET path from a map, or fails.
type pathAdmin struct {
	answers map[string]any
	paths   []string
}

func (a *pathAdmin) Admin(_ context.Context, _, path string, _, out any) (idclient.Response, error) {
	a.paths = append(a.paths, path)
	for p, v := range a.answers {
		if strings.HasPrefix(path, p) {
			answer(out, v)
			return idclient.Response{Status: http.StatusOK}, nil
		}
	}
	return idclient.Response{}, errors.New("down")
}

// TC-1020-15 (the reads): Locked is the brute-force record's disabled
// field, LastSignIn the newest LOGIN's time or 0, and Directory and
// OwnRolesByAccount read the listing and each role's holders, every own
// role kept (geekdojo/geekdojo-brain#1288).
func TestUsers_TC1020_15_Reads(t *testing.T) {
	adm := &pathAdmin{answers: map[string]any{
		"/admin/realms/rasputin/attack-detection/brute-force/users/u1": map[string]any{"disabled": true, "numFailures": 3},
		"/admin/realms/rasputin/events?user=u1":                        []map[string]any{{"time": 1700000000123}},
		"/admin/realms/rasputin/events?user=u2":                        []map[string]any{},
	}}
	u, err := NewUsers(UsersDeps{Admin: adm, Realm: realm, ConsoleClient: consoleClient})
	if err != nil {
		t.Fatal(err)
	}
	if l, err := u.Locked(t.Context(), "u1"); err != nil || !l {
		t.Errorf("Locked = %v, %v", l, err)
	}
	if n, err := u.LastSignIn(t.Context(), "u1"); err != nil || n != 1700000000123 {
		t.Errorf("LastSignIn = %d, %v", n, err)
	}
	if n, err := u.LastSignIn(t.Context(), "u2"); err != nil || n != 0 {
		t.Errorf("LastSignIn with none stored = %d, %v", n, err)
	}
	if !slices.Contains(adm.paths, "/admin/realms/rasputin/events?user=u1&type=LOGIN&first=0&max=1") {
		t.Errorf("the events read: %v", adm.paths)
	}
	if _, err := u.Locked(t.Context(), "u3"); err == nil {
		t.Error("a failed lock read was not an error")
	}
	if _, err := u.LastSignIn(t.Context(), "u3"); err == nil {
		t.Error("a failed events read was not an error")
	}
	if _, err := u.Locked(t.Context(), ""); err == nil {
		t.Error("Locked took no account")
	}
	if _, err := u.LastSignIn(t.Context(), ""); err == nil {
		t.Error("LastSignIn took no account")
	}

	h := newHarness(t)
	h.world()
	h.kc.add(person{sub: "both", name: "both", email: "both@example.invalid", enabled: true, roles: []string{"viewer", "operator"}})
	roles, err := h.users.OwnRolesByAccount(t.Context())
	if err != nil || !slices.Equal(roles[adminA], []string{"admin"}) || !slices.Equal(roles["both"], []string{"operator", "viewer"}) {
		t.Errorf("OwnRolesByAccount = %v, %v", roles, err)
	}
	holders, err := h.users.ConsoleRoleHolders(t.Context())
	if err != nil || len(holders) != len(roles) || !holders["both"] {
		t.Errorf("ConsoleRoleHolders = %v, %v", holders, err)
	}
	listed, err := h.users.Directory(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, l := range listed {
		if l.ID == target {
			found = l.Username == "targetname" && l.Email == "target@example.invalid" && l.AppRole == AppUser && l.Enabled
		}
	}
	if !found {
		t.Errorf("Directory lacks the target as stored: %+v", listed)
	}
}

// TC-1290-28: a designation's console roles reach the row as
// designated.roles, built-in and custom alike; a designation with none
// leaves the key out (geekdojo/geekdojo-brain#1290).
func TestDirectory_TC1290_28_DesignatedRoles(t *testing.T) {
	u, _ := dirFixture()
	des := listDes{ds: []Designation{
		{Sub: "designee", ConsoleRole: "operator", Roles: []string{"operator", "r-129012901290"}, Reason: ReasonPrivileged},
		{Sub: "apps", AppRole: AppAdmin, Reason: ReasonPrivileged},
	}}
	d, err := NewDirectory(DirectoryDeps{Users: u, Designations: des})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := d.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		b, _ := json.Marshal(r.Designated)
		switch r.ID {
		case "designee":
			if r.Designated == nil || !slices.Equal(r.Designated.Roles, []string{"operator", "r-129012901290"}) {
				t.Errorf("TC-1290-28 designee: %s", b)
			}
		case "apps":
			if r.Designated == nil || strings.Contains(string(b), `"roles"`) {
				t.Errorf("TC-1290-28 no roles: %s, want no roles key", b)
			}
		}
	}
}
