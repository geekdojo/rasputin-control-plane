package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

const (
	meAppsDeclaring = "01JQ3K7Z9V2M8X4N6R5T0B1D2A"
	meAppsPending   = "01JQ3K7Z9V2M8X4N6R5T0B1D2B"
	meAppsHash      = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func meAppsSSO() *tileschema.SSO {
	return &tileschema.SSO{Delivery: "env", Client: "confidential", URLs: "single", RedirectPaths: []string{"/cb"}, AccountKey: "sub",
		Logout: &tileschema.SSOLogout{BackchannelPath: "/bc"}, LocalCredentials: []string{"App passwords"}}
}

// meAppsFixture adds two apps with sign-in on, one whose client is a hash
// and one still pending, and installs SignInApps with access.
func meAppsFixture(t *testing.T, access func(context.Context, string) (bool, error)) *apiFixture {
	t.Helper()
	f := newAPIFixture(t)
	now := time.Now().UTC()
	for id, record := range map[string]string{meAppsDeclaring: meAppsHash, meAppsPending: apps.SSOClientPending} {
		a := &apps.App{ID: id, Name: "app" + id[len(id)-2:], ComposeYAML: "services: {}\n", TargetNode: "n1", SSO: meAppsSSO(),
			LastStatus: proto.AppStatusRunning, CreatedAt: now, UpdatedAt: now}
		if err := f.appsStore.Create(f.ctx, a); err != nil {
			t.Fatal(err)
		}
		if err := f.appsStore.SetSSOClient(f.ctx, id, record); err != nil {
			t.Fatal(err)
		}
	}
	s, err := apps.NewSignInApps(apps.SignInAppsDeps{Store: f.appsStore, Access: access})
	if err != nil {
		t.Fatal(err)
	}
	f.srv.SetSignInApps(s)
	return f
}

// TC-1029-16: GET /api/me/apps on the console mux and on the account mux
// answers the one app with sign-in on and a hash client, with SignOutOf's
// value; a person without app access gets []; no session is 401; a failing
// access read is 503 with its coded sentence and one WARN with cause.
func TestMyApps_TC1029_16(t *testing.T) {
	access := func(_ context.Context, sub string) (bool, error) {
		if sub == "sub-broken" {
			return false, errors.New("identity service down")
		}
		return sub != "sub-noapps", nil
	}
	f := meAppsFixture(t, access)
	want := []apps.SignInApp{{Name: "app2A", SignOut: apps.SignOutOf(meAppsSSO())}}
	check := func(name string, w interface {
		Result() *http.Response
	}, code int, body []byte) {
		t.Helper()
		if code != http.StatusOK {
			t.Fatalf("%s: %d %s", name, code, body)
		}
		var got []apps.SignInApp
		if err := json.Unmarshal(body, &got); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %s, want %+v", name, body, want)
		}
	}
	w := f.do(t, http.MethodGet, "/api/me/apps", "", f.authenticateAs(t, "sub-pat", "pat", "viewer"))
	check("console", w, w.Code, w.Body.Bytes())
	h := accountMuxOn(t, f)
	aw := accountDo(h, http.MethodGet, "/api/me/apps", "", f.accountSession(t, "sub-pat"), nil)
	check("account", aw, aw.Code, aw.Body.Bytes())
	var raw []map[string]any
	_ = json.Unmarshal(aw.Body.Bytes(), &raw)
	if so, _ := raw[0]["signOut"].(map[string]any); so["reach"] != "now" || so["lines"] == nil {
		t.Errorf("signOut on the wire: %v", raw[0]["signOut"])
	}

	if w := f.do(t, http.MethodGet, "/api/me/apps", "", f.authenticateAs(t, "sub-noapps", "nora", "viewer")); w.Code != http.StatusOK || w.Body.String() != "[]\n" {
		t.Errorf("no app access: %d %q, want 200 []", w.Code, w.Body.String())
	}
	if w := f.do(t, http.MethodGet, "/api/me/apps", "", nil); w.Code != http.StatusUnauthorized {
		t.Errorf("no session: %d, want 401", w.Code)
	}
	w = f.do(t, http.MethodGet, "/api/me/apps", "", f.authenticateAs(t, "sub-broken", "bo", "viewer"))
	if w.Code != http.StatusServiceUnavailable || coded(t, w).Code != codeAppsUnread || coded(t, w).Error != "Your apps could not be read. Try again." {
		t.Errorf("failing read: %d %s", w.Code, w.Body.String())
	}
	recs := f.logs.withAttr("code", codeAppsUnread)
	if len(recs) != 1 || recs[0].Level != slog.LevelWarn {
		t.Fatalf("%d records for the failing read", len(recs))
	}
	if got := attrOf(recs[0], "cause"); got != "read" {
		t.Errorf("cause %q", got)
	}
}

// attrOf is rec's attribute key, "" when absent.
func attrOf(rec slog.Record, key string) string {
	v := ""
	rec.Attrs(func(a slog.Attr) bool {
		if a.Key == key {
			v = a.Value.String()
			return false
		}
		return true
	})
	return v
}

// TC-1029-13: GET /api/apps/{id}/sso serves the declared sign-out, equal to
// SignOutOf(app.SSO), reach and lines included.
func TestGetAppSSO_TC1029_13_SignOut(t *testing.T) {
	f := meAppsFixture(t, func(context.Context, string) (bool, error) { return true, nil })
	w := f.do(t, http.MethodGet, ssoPath(meAppsDeclaring), "", f.authenticateAs(t, "sub-viewer", "viewer", "viewer"))
	if w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	var st apps.SSOState
	if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil || !reflect.DeepEqual(st.SignOut, apps.SignOutOf(meAppsSSO())) {
		t.Errorf("signOut %+v, want %+v", st.SignOut, apps.SignOutOf(meAppsSSO()))
	}
	if st.SignOut.Reach != apps.ReachNow || len(st.SignOut.Lines) != 2 {
		t.Errorf("reach %q lines %q", st.SignOut.Reach, st.SignOut.Lines)
	}
}

// probeMyAppsIDOR (TC-1029-16): an account id in the query changes nothing:
// the access read is asked of the caller's own sub only, and a caller
// without app access gets [] even when the account named has apps.
func probeMyAppsIDOR(t *testing.T) {
	var asked []string
	f := meAppsFixture(t, func(_ context.Context, sub string) (bool, error) {
		asked = append(asked, sub)
		return sub == "sub-bob", nil
	})
	w := f.do(t, http.MethodGet, "/api/me/apps?accountId=sub-bob&sub=sub-bob", "", f.authenticateAs(t, "sub-alice", "alice", "viewer"))
	if w.Code != http.StatusOK || w.Body.String() != "[]\n" {
		t.Errorf("Alice naming Bob: %d %q, want 200 []", w.Code, w.Body.String())
	}
	if len(asked) != 1 || asked[0] != "sub-alice" {
		t.Errorf("the access read was asked of %v, want only sub-alice", asked)
	}
}
