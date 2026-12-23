package apps

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

const testBackchannelBase = "https://127.0.0.1/api/identity/backchannel/"

func declaring() *tileschema.SSO {
	s := confidential()
	s.Logout = &tileschema.SSOLogout{BackchannelPath: "/api/oauth/backchannel"}
	return s
}

// TC-1029-10 (the apps half): an app whose tile declares
// logout.backchannelPath gets base + app-<id> and the session flag; one
// that does not gets exactly the URL held absent.
func TestAppClient_TC1029_10_Backchannel(t *testing.T) {
	r := newSSORig(t, false)
	r.svc.d.BackchannelBase = testBackchannelBase
	yes := r.add(appA, declaring(), nil)
	no := r.add(appB, confidential(), nil)
	a := r.svc.appClient(yes)
	if a.BackchannelURL != testBackchannelBase+"app-"+appA {
		t.Errorf("declaring: BackchannelURL %q", a.BackchannelURL)
	}
	got := flows.RenderAppClient(a).Attributes
	if got[flows.AttrBackchannelURL] != a.BackchannelURL || got[flows.AttrBackchannelSession] != "true" {
		t.Errorf("declaring attributes %v", got)
	}
	b := r.svc.appClient(no)
	if b.BackchannelURL != "" {
		t.Errorf("non-declaring: BackchannelURL %q", b.BackchannelURL)
	}
	got = flows.RenderAppClient(b).Attributes
	if v, ok := got[flows.AttrBackchannelURL]; !ok || v != "" {
		t.Errorf("non-declaring url %q %v", v, ok)
	}
	if _, ok := got[flows.AttrBackchannelSession]; ok {
		t.Error("non-declaring: the session flag is owned")
	}
}

// TC-1029-12: the one declared sign-out value, with its sentences in Go.
func TestSignOutOf_TC1029_12(t *testing.T) {
	logout := &tileschema.SSOLogout{BackchannelPath: "/bc"}
	for _, c := range []struct {
		name  string
		sso   tileschema.SSO
		reach string
		bound string
		lines []string
	}{
		{"logout", tileschema.SSO{Logout: logout}, ReachNow, "", []string{"Signing out ends its session now."}},
		{"refresh", tileschema.SSO{RefreshChecksIdP: true}, ReachNextRefresh, "", []string{"Signing out ends its session at its next refresh."}},
		{"own with bound", tileschema.SSO{SessionBound: "30 days"}, ReachOwnSession, "30 days", []string{"Its own session continues until it ends there: 30 days."}},
		{"own no bound", tileschema.SSO{}, ReachOwnSession, "", []string{"Its own session continues until it ends there."}},
		{"logout wins", tileschema.SSO{Logout: logout, RefreshChecksIdP: true}, ReachNow, "", []string{"Signing out ends its session now."}},
		{"labels", tileschema.SSO{Logout: logout, LocalCredentials: []string{"App passwords", "API keys"}}, ReachNow, "",
			[]string{"Signing out ends its session now.", "Not affected: App passwords and API keys."}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := SignOutOf(&c.sso)
			if got.Reach != c.reach || got.Bound != c.bound || !slices.Equal(got.Lines, c.lines) {
				t.Errorf("got %+v, want reach %s bound %q lines %q", got, c.reach, c.bound, c.lines)
			}
			if !slices.Equal(got.NotAffected, c.sso.LocalCredentials) {
				t.Errorf("NotAffected %v, want %v", got.NotAffected, c.sso.LocalCredentials)
			}
		})
	}
}

// TC-1029-13 (the value half): the drawer's state carries SignOutOf.
func TestSSOState_TC1029_13_SignOut(t *testing.T) {
	app := &App{ID: appA, SSO: declaring()}
	st, _ := SSOStateOf(app, "")
	if !reflect.DeepEqual(st.SignOut, SignOutOf(app.SSO)) || st.SignOut.Reach != ReachNow {
		t.Errorf("signOut %+v", st.SignOut)
	}
}

// signInRig is SignInApps over the rig's real store.
func signInRig(t *testing.T, access func(context.Context, string) (bool, error)) (*ssoRig, *SignInApps) {
	t.Helper()
	r := newSSORig(t, false)
	if access == nil {
		access = func(context.Context, string) (bool, error) { return true, nil }
	}
	s, err := NewSignInApps(SignInAppsDeps{Store: r.store, Access: access})
	if err != nil {
		t.Fatal(err)
	}
	return r, s
}

// addApp is r.add, with the published port written to the row.
func addApp(r *ssoRig, id string, sso *tileschema.SSO, record string, port int) {
	r.t.Helper()
	r.add(id, sso, func(a *App) { a.SSOClient = record })
	if _, err := r.store.db.Exec(`UPDATE apps SET published_port = ? WHERE id = ?`, port, id); err != nil {
		r.t.Fatal(err)
	}
}

// failingList is a store whose reads fail.
type failingList struct{}

func (failingList) Get(context.Context, string) (*App, error) { return nil, errors.New("disk gone") }
func (failingList) List(context.Context) ([]*App, error)      { return nil, errors.New("disk gone") }

// TC-1029-14: the back-channel target of each kind of client id.
func TestBackchannelTarget_TC1029_14(t *testing.T) {
	r, s := signInRig(t, nil)
	const appD, appE = "01JQ3K7Z9V2M8X4N6R5T0B1C2D", "01JQ3K7Z9V2M8X4N6R5T0B1C2E"
	addApp(r, appA, declaring(), aHash, 8080)
	addApp(r, appB, confidential(), aHash, 8080)
	addApp(r, appC, declaring(), SSOClientPending, 8080)
	addApp(r, appD, declaring(), aHash, 0)
	ctx := t.Context()
	tg, ok, err := s.BackchannelTarget(ctx, "app-"+appA)
	want := Target{AppID: appA, Name: r.get(appA).Name, Node: "n1", Port: 8080, Path: "/api/oauth/backchannel"}
	if err != nil || !ok || tg != want {
		t.Errorf("declaring: %+v %v %v, want %+v", tg, ok, err, want)
	}
	for name, id := range map[string]string{
		"non-declaring": "app-" + appB, "record not a hash": "app-" + appC, "no published port": "app-" + appD,
		"unknown id": "app-" + appE, "not a ULID": "app-notaulid", "not an app client": "rasputin-console",
	} {
		if tg, ok, err := s.BackchannelTarget(ctx, id); ok || err != nil {
			t.Errorf("%s: %+v %v %v, want false and no error", name, tg, ok, err)
		}
	}
	bad, _ := NewSignInApps(SignInAppsDeps{Store: failingList{}, Access: func(context.Context, string) (bool, error) { return true, nil }})
	if _, ok, err := bad.BackchannelTarget(ctx, "app-"+appA); ok || err == nil {
		t.Errorf("a store read error: %v %v, want an error", ok, err)
	}
}

// For's reads: sign-in on with a hash record only, none without access.
func TestSignInAppsFor_TC1029_16_Value(t *testing.T) {
	r, s := signInRig(t, func(_ context.Context, sub string) (bool, error) { return sub == "with", nil })
	addApp(r, appA, declaring(), aHash, 8080)
	addApp(r, appB, confidential(), SSOClientPending, 8080)
	got, err := s.For(t.Context(), "with")
	if err != nil || len(got) != 1 || got[0].Name != r.get(appA).Name || !reflect.DeepEqual(got[0].SignOut, SignOutOf(declaring())) {
		t.Errorf("with access: %+v %v", got, err)
	}
	if got, err := s.For(t.Context(), "without"); err != nil || got == nil || len(got) != 0 {
		t.Errorf("without access: %+v %v, want []", got, err)
	}
}

// ackFacts is the target account's state.
type ackFacts struct{}

func (ackFacts) Facts(_ context.Context, sub string) (authz.AccountFacts, error) {
	return authz.AccountFacts{Sub: sub, Username: "pat", Enabled: true, AppRole: "user"}, nil
}

// TC-1029-15: REMOVE ACCESS, DISABLE and DELETE name the own-session apps
// (Karakeep and Mealie) and neither the reach-now nor the next-refresh app,
// through accounts.NewAcks over ConsequenceApps; a failing apps read refuses
// the acknowledgement with ErrIdentityUnavailable.
func TestConsequenceSentences_TC1029_15(t *testing.T) {
	r, s := signInRig(t, nil)
	const appD = "01JQ3K7Z9V2M8X4N6R5T0B1C2D"
	refresh := confidential()
	refresh.RefreshChecksIdP = true
	for _, a := range []struct {
		id, name string
		sso      *tileschema.SSO
	}{{appA, "Immich", declaring()}, {appB, "Vaultwarden", refresh}, {appC, "Karakeep", confidential()}, {appD, "Mealie", confidential()}} {
		addApp(r, a.id, a.sso, aHash, 8080)
		if _, err := r.store.db.Exec(`UPDATE apps SET name = ? WHERE id = ?`, a.name, a.id); err != nil {
			t.Fatal(err)
		}
	}
	acks, err := accounts.NewAcks(accounts.AcksDeps{Facts: ackFacts{}, Apps: ConsequenceApps{Apps: s}})
	if err != nil {
		t.Fatal(err)
	}
	spec := []byte(`{"accountId":"acct-1"}`)
	for _, k := range []string{accounts.KindRevokeAccess, accounts.KindDisable, accounts.KindDelete} {
		c, err := acks.Confirm(t.Context(), k, spec, "")
		if err != nil || c == nil {
			t.Fatalf("%s: %+v %v", k, c, err)
		}
		if !strings.HasSuffix(c.Sentence, "Karakeep and Mealie keep their own session until it ends there.") ||
			strings.Contains(c.Sentence, "Immich") || strings.Contains(c.Sentence, "Vaultwarden") {
			t.Errorf("%s: %q", k, c.Sentence)
		}
	}
	bad, _ := NewSignInApps(SignInAppsDeps{Store: failingList{}, Access: func(context.Context, string) (bool, error) { return true, nil }})
	acks, _ = accounts.NewAcks(accounts.AcksDeps{Facts: ackFacts{}, Apps: ConsequenceApps{Apps: bad}})
	if c, err := acks.Confirm(t.Context(), accounts.KindDisable, spec, ""); c != nil || !errors.Is(err, accounts.ErrIdentityUnavailable) {
		t.Errorf("a failing apps read: %+v %v, want ErrIdentityUnavailable", c, err)
	}
}
