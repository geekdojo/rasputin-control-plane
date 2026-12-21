package markers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

const userID = "4f1c7a2e-user"

// fakeAdmin is one account over the Admin API. Each credential's id is
// its type with "-id" appended; a moveAfter reorders creds.
type fakeAdmin struct {
	mu    sync.Mutex
	user  map[string]any
	roles []string
	creds []string
	puts  []map[string]any
	fail  error
	// failOn fails the calls whose "METHOD path" it returns an error for.
	failOn func(call string) error
	// calls is every call, "METHOD path", in order; posts is each POST's body.
	calls []string
	posts []any
}

func (f *fakeAdmin) Admin(_ context.Context, method, path string, in, out any) (idclient.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, method+" "+path)
	if method == http.MethodPost {
		f.posts = append(f.posts, in)
	}
	if f.fail != nil {
		return idclient.Response{}, f.fail
	}
	if f.failOn != nil {
		if err := f.failOn(method + " " + path); err != nil {
			return idclient.Response{}, err
		}
	}
	rt := func(v any) error {
		b, _ := json.Marshal(v)
		return json.Unmarshal(b, out)
	}
	base := "/admin/realms/rasputin"
	switch {
	case method == http.MethodGet && path == base+"/users/"+userID:
		return idclient.Response{Status: 200}, rt(f.user)
	case method == http.MethodPut && path == base+"/users/"+userID:
		var b map[string]any
		raw, _ := json.Marshal(in)
		_ = json.Unmarshal(raw, &b)
		f.puts = append(f.puts, b)
		f.user["attributes"] = b["attributes"]
		return idclient.Response{Status: 204}, nil
	case method == http.MethodGet && path == base+"/users/"+userID+"/credentials":
		var list []map[string]string
		for _, c := range f.creds {
			list = append(list, map[string]string{"id": c + "-id", "type": c})
		}
		return idclient.Response{Status: 200}, rt(list)
	case method == http.MethodPost && strings.HasPrefix(path, base+"/users/"+userID+"/credentials/"):
		id, after, ok := strings.Cut(strings.TrimPrefix(path, base+"/users/"+userID+"/credentials/"), "/moveAfter/")
		i, j := slices.Index(f.creds, strings.TrimSuffix(id, "-id")), slices.Index(f.creds, strings.TrimSuffix(after, "-id"))
		if !ok || i < 0 || j < 0 {
			break
		}
		moved := f.creds[i]
		f.creds = slices.Delete(f.creds, i, i+1)
		j = slices.Index(f.creds, strings.TrimSuffix(after, "-id"))
		f.creds = slices.Insert(f.creds, j+1, moved)
		return idclient.Response{Status: 204}, nil
	case method == http.MethodGet && strings.HasPrefix(path, base+"/clients?clientId="):
		return idclient.Response{Status: 200}, rt([]map[string]string{{"id": "console-uuid"}})
	case method == http.MethodGet && path == base+"/users/"+userID+"/role-mappings/clients/console-uuid/composite":
		var list []map[string]string
		for _, r := range f.roles {
			list = append(list, map[string]string{"name": r})
		}
		return idclient.Response{Status: 200}, rt(list)
	}
	return idclient.Response{}, errors.New("unexpected " + method + " " + path)
}

func newUser() map[string]any {
	return map[string]any{"id": userID, "username": "ana", "email": "ana@x.invalid", "firstName": "Ana",
		"requiredActions": []any{"CONFIGURE_RECOVERY_AUTHN_CODES"}, "attributes": map[string]any{"pet": []any{"cat"}}}
}

func newWriter(t *testing.T, f *fakeAdmin) (*Writer, *logkittest.Recorder) {
	t.Helper()
	log, rec := logkittest.New()
	w, err := New(Deps{Admin: f, Realm: "rasputin", Lock: &sync.Mutex{}, Log: log, DoorOf: func(c string) (flows.Door, bool) {
		switch c {
		case "rasputin-console":
			return flows.DoorHome, true
		case "rasputin-account":
			return flows.DoorApp, true
		}
		return "", false
	}})
	if err != nil {
		t.Fatal(err)
	}
	return w, rec
}

func markersOf(f *fakeAdmin) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	attrs, _ := f.user["attributes"].(map[string]any)
	var out []string
	for _, m := range flows.Markers {
		if vs, _ := attrs[m].([]any); len(vs) == 1 && vs[0] == "true" {
			out = append(out, m)
		}
	}
	slices.Sort(out)
	return out
}

func sorted(s ...string) []string { slices.Sort(s); return s }

// TC-987-36 (revised by TC-1167-30): the markers each credential event
// sets, for privileged, unprivileged and opted-in accounts; what sets nothing; the unknown-client and Admin
// failure WARNs; the attribute map preserved; and the corrections count.
func TestUserEvent_Markers(t *testing.T) {
	cases := []struct {
		name, typ, cred, client string
		roles                   []string
		attrs                   map[string]any
		want                    []string
	}{
		{"home passkey", "UPDATE_CREDENTIAL", "webauthn-passwordless", "rasputin-console", nil, nil,
			sorted(flows.MarkerWebAuthnHome, flows.MarkerSecondStepHome, flows.MarkerSecondStepAny)},
		{"app security key", "UPDATE_CREDENTIAL", "webauthn", "rasputin-account", nil, nil,
			sorted(flows.MarkerWebAuthnApp, flows.MarkerSecondStepApp, flows.MarkerSecondStepAny)},
		{"authenticator app", "UPDATE_TOTP", "otp", "rasputin-account", nil, nil,
			sorted(flows.MarkerSecondStepHome, flows.MarkerSecondStepApp, flows.MarkerSecondStepAny)},
		{"authenticator app by UPDATE_CREDENTIAL", "UPDATE_CREDENTIAL", "otp", "rasputin-console", nil, nil,
			sorted(flows.MarkerSecondStepHome, flows.MarkerSecondStepApp, flows.MarkerSecondStepAny)},
		// TC-1167-30: a privileged account without the setting gets only
		// its door's markers, as anyone does.
		{"console admin's home passkey", "UPDATE_CREDENTIAL", "webauthn-passwordless", "rasputin-console", []string{"admin"}, nil,
			sorted(flows.MarkerWebAuthnHome, flows.MarkerSecondStepHome, flows.MarkerSecondStepAny)},
		{"operator's app passkey", "UPDATE_CREDENTIAL", "webauthn", "rasputin-account", []string{"operator"}, nil,
			sorted(flows.MarkerWebAuthnApp, flows.MarkerSecondStepApp, flows.MarkerSecondStepAny)},
		{"app admin's passkey", "UPDATE_CREDENTIAL", "webauthn", "rasputin-console", nil, map[string]any{"rasputin_app_role": []any{"admin"}},
			sorted(flows.MarkerWebAuthnHome, flows.MarkerSecondStepHome, flows.MarkerSecondStepAny)},
		{"gear-admin's passkey", "UPDATE_CREDENTIAL", "webauthn", "rasputin-console", nil, map[string]any{"rasputin_network": []any{"gear-read", "gear-admin"}},
			sorted(flows.MarkerWebAuthnHome, flows.MarkerSecondStepHome, flows.MarkerSecondStepAny)},
		// TC-1167-30, J1 option (i): an account that requires a second step
		// has its app-door second-step marker follow _any.
		{"opted-in account's home passkey", "UPDATE_CREDENTIAL", "webauthn-passwordless", "rasputin-console", nil, map[string]any{flows.AttrRequireMFA: []any{"true"}},
			sorted(flows.MarkerWebAuthnHome, flows.MarkerSecondStepHome, flows.MarkerSecondStepApp, flows.MarkerSecondStepAny)},
		{"recovery codes", "UPDATE_CREDENTIAL", "recovery-authn-codes", "rasputin-console", []string{"admin"}, nil, nil},
		{"a password", "UPDATE_PASSWORD", "password", "rasputin-console", nil, nil, nil},
		{"a sign-in", "LOGIN", "", "rasputin-console", nil, nil, nil},
		// TC-1191-06: a failed credential change stores nothing, so it
		// sets no marker, whatever the credential and door.
		{"a failed home passkey", "UPDATE_CREDENTIAL_ERROR", "webauthn-passwordless", "rasputin-console", nil, nil, nil},
		{"a failed app security key", "UPDATE_CREDENTIAL_ERROR", "webauthn", "rasputin-account", nil, nil, nil},
		{"a failed authenticator app", "UPDATE_CREDENTIAL_ERROR", "otp", "rasputin-console", nil, nil, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := &fakeAdmin{user: newUser(), roles: c.roles}
			for k, v := range c.attrs {
				f.user["attributes"].(map[string]any)[k] = v
			}
			w, _ := newWriter(t, f)
			w.UserEvent(t.Context(), events.UserEvent{Type: c.typ, CredentialType: c.cred, ClientID: c.client, UserID: userID})
			if got := markersOf(f); !slices.Equal(got, c.want) {
				t.Errorf("markers %v, want %v", got, c.want)
			}
			wantPuts := 0
			if len(c.want) > 0 {
				wantPuts = 1
			}
			if len(f.puts) != wantPuts || w.Corrections() != uint64(wantPuts) {
				t.Fatalf("%d PUTs, %d corrections, want %d", len(f.puts), w.Corrections(), wantPuts)
			}
			if wantPuts == 1 {
				put := f.puts[0]
				if _, ok := put["requiredActions"]; ok {
					t.Error("the PUT carries the required actions")
				}
				if put["username"] != "ana" || put["email"] != "ana@x.invalid" || put["firstName"] != "Ana" {
					t.Errorf("the PUT lost a profile field: %v", put)
				}
				if a := put["attributes"].(map[string]any); a["pet"] == nil {
					t.Error("an attribute the writer does not own was dropped")
				}
			}
			// The same event again changes nothing and is not a correction.
			w.UserEvent(t.Context(), events.UserEvent{Type: c.typ, CredentialType: c.cred, ClientID: c.client, UserID: userID})
			if w.Corrections() != uint64(wantPuts) {
				t.Errorf("a repeat counted as a correction")
			}
		})
	}

	f := &fakeAdmin{user: newUser()}
	w, rec := newWriter(t, f)
	for _, client := range []string{"", "some-app"} {
		w.UserEvent(t.Context(), events.UserEvent{Type: "UPDATE_CREDENTIAL", CredentialType: "webauthn", ClientID: client, UserID: userID})
	}
	if len(f.puts) != 0 || len(rec.Matching(slog.LevelWarn, "A passkey was stored at a client no door serves, so no marker was set.")) != 2 {
		t.Errorf("an unknown client wrote %d times:\n%s", len(f.puts), rec.Text())
	}

	f = &fakeAdmin{user: newUser(), fail: &idclient.Error{Op: "admin", Path: "/admin/realms/rasputin/users/" + userID, Status: 503, Kind: idclient.ErrUnreachable}}
	w, rec = newWriter(t, f)
	for range 3 {
		w.UserEvent(t.Context(), events.UserEvent{Type: "UPDATE_TOTP", CredentialType: "otp", ClientID: "rasputin-console", UserID: userID})
	}
	warns := rec.Matching(slog.LevelWarn, "A sign-in marker could not be written; the next credential event writes it.")
	if len(warns) != 1 || strings.Contains(rec.Text(), userID) {
		t.Errorf("%d WARNs, want 1, with no user id:\n%s", len(warns), rec.Text())
	}
	f.fail = nil
	w.UserEvent(t.Context(), events.UserEvent{Type: "UPDATE_TOTP", CredentialType: "otp", ClientID: "rasputin-console", UserID: userID})
	f.fail = errors.New("down again")
	w.UserEvent(t.Context(), events.UserEvent{Type: "UPDATE_TOTP", CredentialType: "otp", ClientID: "rasputin-console", UserID: userID})
	if n := len(rec.Matching(slog.LevelWarn, "A sign-in marker could not be written; the next credential event writes it.")); n != 2 {
		t.Errorf("%d WARNs over two outages, want 2", n)
	}
}

// TC-987-37, TC-1167-30: BeforeRequire writes both doors' second-step markers and
// _any for an account holding an authenticator app or a passkey, refuses
// one holding none with ErrNoSecondStep, and wraps a read error; neither
// refusal writes.
func TestBeforeRequire(t *testing.T) {
	for _, creds := range [][]string{{"password", "otp"}, {"webauthn"}, {"webauthn-passwordless", "recovery-authn-codes"}} {
		f := &fakeAdmin{user: newUser(), creds: creds}
		w, _ := newWriter(t, f)
		if err := w.BeforeRequire(t.Context(), userID); err != nil {
			t.Fatalf("%v: %v", creds, err)
		}
		if got := markersOf(f); !slices.Equal(got, sorted(flows.MarkerSecondStepHome, flows.MarkerSecondStepApp, flows.MarkerSecondStepAny)) {
			t.Errorf("%v: markers %v", creds, got)
		}
	}
	f := &fakeAdmin{user: newUser(), creds: []string{"password", "recovery-authn-codes"}}
	w, _ := newWriter(t, f)
	if err := w.BeforeRequire(t.Context(), userID); !errors.Is(err, ErrNoSecondStep) || len(f.puts) != 0 {
		t.Errorf("no second step: %v, %d writes", err, len(f.puts))
	}
	down := errors.New("down")
	f = &fakeAdmin{user: newUser(), fail: down}
	w, _ = newWriter(t, f)
	if err := w.BeforeRequire(t.Context(), userID); !errors.Is(err, down) || errors.Is(err, ErrNoSecondStep) {
		t.Errorf("a read error: %v", err)
	}
}

func TestNew_Refuses(t *testing.T) {
	log, _ := logkittest.New()
	good := Deps{Admin: &fakeAdmin{}, Realm: "r", DoorOf: func(string) (flows.Door, bool) { return "", false }, Lock: &sync.Mutex{}, Log: log}
	if _, err := New(good); err != nil {
		t.Fatalf("New with every collaborator: %v", err)
	}
	for name, mut := range map[string]func(*Deps){
		"Admin": func(d *Deps) { d.Admin = nil }, "Realm": func(d *Deps) { d.Realm = "" },
		"DoorOf": func(d *Deps) { d.DoorOf = nil }, "Log": func(d *Deps) { d.Log = nil },
		"Lock": func(d *Deps) { d.Lock = nil },
	} {
		d := good
		mut(&d)
		if _, err := New(d); err == nil {
			t.Errorf("New with no %s succeeded", name)
		}
	}
}

// TC-994-19: AfterRemoval recomputes the markers from what remains (F-994-05).
func TestAfterRemoval_TC994_19(t *testing.T) {
	all := func() map[string]any {
		return map[string]any{"pet": []any{"cat"},
			flows.MarkerWebAuthnHome: []any{"true"}, flows.MarkerWebAuthnApp: []any{"true"},
			flows.MarkerSecondStepHome: []any{"true"}, flows.MarkerSecondStepApp: []any{"true"}, flows.MarkerSecondStepAny: []any{"true"}}
	}
	homeOnly := func() map[string]any {
		return map[string]any{flows.MarkerWebAuthnHome: []any{"true"}, flows.MarkerSecondStepHome: []any{"true"},
			flows.MarkerSecondStepApp: []any{"true"}, flows.MarkerSecondStepAny: []any{"true"}}
	}
	cases := []struct {
		name   string
		attrs  map[string]any
		creds  []string
		roles  []string
		want   []string
		writes int
	}{
		{"a: no second step left", all(), []string{"password", "recovery-authn-codes"}, nil, nil, 1},
		{"b: an authenticator app only", all(), []string{"password", "otp"}, nil,
			sorted(flows.MarkerSecondStepHome, flows.MarkerSecondStepApp, flows.MarkerSecondStepAny), 1},
		{"c: a home passkey only, unprivileged", homeOnly(), []string{"password", "webauthn"}, nil,
			sorted(flows.MarkerWebAuthnHome, flows.MarkerSecondStepHome, flows.MarkerSecondStepAny), 1},
		// TC-1167-30: a privileged account without the setting is recomputed
		// as anyone is; an opted-in one keeps its app-door marker following
		// _any; once its setting is gone it is recomputed as anyone is.
		{"c: a home passkey only, privileged", homeOnly(), []string{"password", "webauthn"}, []string{"operator"},
			sorted(flows.MarkerWebAuthnHome, flows.MarkerSecondStepHome, flows.MarkerSecondStepAny), 1},
		{"c: a home passkey only, opted in", withRequire(homeOnly()), []string{"password", "webauthn"}, nil,
			sorted(flows.MarkerWebAuthnHome, flows.MarkerSecondStepHome, flows.MarkerSecondStepApp, flows.MarkerSecondStepAny), 0},
		{"c: a home passkey only, setting removed", homeOnly(), []string{"password", "webauthn"}, nil,
			sorted(flows.MarkerWebAuthnHome, flows.MarkerSecondStepHome, flows.MarkerSecondStepAny), 1},
		{"a: opted in, no second step left", withRequire(all()), []string{"password", "recovery-authn-codes"}, nil, nil, 1},
		{"d: unchanged", all(), []string{"otp", "webauthn-passwordless"}, nil,
			sorted(flows.Markers...), 0},
	}
	for _, c := range cases {
		u := newUser()
		u["attributes"] = c.attrs
		f := &fakeAdmin{user: u, creds: c.creds, roles: c.roles}
		w, _ := newWriter(t, f)
		if err := w.AfterRemoval(t.Context(), userID); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := markersOf(f); !slices.Equal(got, c.want) || len(f.puts) != c.writes {
			t.Errorf("%s: markers %v (%d writes), want %v (%d)", c.name, got, len(f.puts), c.want, c.writes)
		}
		if c.writes > 0 {
			if a := f.puts[0]["attributes"].(map[string]any); c.name[0] == 'a' && a["pet"] == nil {
				t.Errorf("%s: the other attributes were not written back", c.name)
			}
		}
	}
	f := &fakeAdmin{user: newUser(), fail: errors.New("down")}
	w, _ := newWriter(t, f)
	if err := w.AfterRemoval(t.Context(), userID); err == nil || len(f.puts) != 0 {
		t.Errorf("a failed read: %v, %d writes", err, len(f.puts))
	}
}

// withRequire is attrs with the require-a-second-step setting on.
func withRequire(attrs map[string]any) map[string]any {
	attrs[flows.AttrRequireMFA] = []any{"true"}
	return attrs
}

func creds(types ...string) []credential {
	out := make([]credential, 0, len(types))
	for _, t := range types {
		out = append(out, credential{ID: t + "-id", Type: t})
	}
	return out
}

// TC-1160-01, TC-1160-02: codesMove moves recovery codes that come before
// an authenticator app, a passkey or a security key after the last
// credential, in listing order.
func TestCodesMove_TC1160_01_02(t *testing.T) {
	for _, c := range []struct {
		name      string
		list      []credential
		wantAfter string
	}{
		{"TC-1160-01 before an authenticator app", creds("password", TypeRecoveryCodes, "otp"), "otp-id"},
		{"TC-1160-02 before a passkey", creds(TypeRecoveryCodes, "webauthn-passwordless"), "webauthn-passwordless-id"},
		{"TC-1160-02 before a security key", creds(TypeRecoveryCodes, "webauthn", "otp"), "otp-id"},
	} {
		id, after, ok := codesMove(c.list)
		if !ok || id != TypeRecoveryCodes+"-id" || after != c.wantAfter {
			t.Errorf("%s: (%q, %q, %v), want (%q, %q, true)", c.name, id, after, ok, TypeRecoveryCodes+"-id", c.wantAfter)
		}
	}
}

// TC-1160-03: no move for codes already after every second step, no
// codes, codes with only a password after them, or no credentials. The
// listing order is the only input (F-1160-01).
func TestCodesMove_NoMove_TC1160_03(t *testing.T) {
	for _, list := range [][]credential{
		creds("otp", TypeRecoveryCodes),
		creds("webauthn", "otp", TypeRecoveryCodes),
		creds("password", "otp"),
		creds(TypeRecoveryCodes, "password"),
		nil,
	} {
		if id, after, ok := codesMove(list); ok {
			t.Errorf("%v: a move of %q after %q, want none", list, id, after)
		}
	}
}

// moves is the moveAfter POSTs f recorded.
func moves(f *fakeAdmin) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.calls {
		if strings.HasPrefix(c, http.MethodPost+" ") && strings.Contains(c, "/moveAfter/") {
			out = append(out, c)
		}
	}
	return out
}

const credsPath = "/admin/realms/rasputin/users/" + userID + "/credentials"

// TC-1160-04: an authenticator-app event on a codes-first account writes
// the markers, reads the credentials and makes exactly one moveAfter POST
// with no body; with every marker already set it writes no marker and
// still moves the codes.
func TestUserEvent_OrdersCodesLast_TC1160_04(t *testing.T) {
	otp := events.UserEvent{Type: "UPDATE_CREDENTIAL", CredentialType: "otp", ClientID: "rasputin-console", UserID: userID}
	move := http.MethodPost + " " + credsPath + "/" + TypeRecoveryCodes + "-id/moveAfter/otp-id"

	f := &fakeAdmin{user: newUser(), creds: []string{TypeRecoveryCodes, "otp"}}
	w, _ := newWriter(t, f)
	w.UserEvent(t.Context(), otp)
	put, get := slices.Index(f.calls, http.MethodPut+" /admin/realms/rasputin/users/"+userID), slices.Index(f.calls, http.MethodGet+" "+credsPath)
	if put < 0 || get < put || f.calls[len(f.calls)-1] != move || !slices.Equal(moves(f), []string{move}) {
		t.Errorf("calls %v, want the marker PUT, then the credentials GET, then one %s", f.calls, move)
	}
	if len(f.posts) != 1 || f.posts[0] != nil {
		t.Errorf("POST bodies %v, want one nil body", f.posts)
	}
	if !slices.Equal(f.creds, []string{"otp", TypeRecoveryCodes}) {
		t.Errorf("credentials %v after the move", f.creds)
	}

	u := newUser()
	attrs := u["attributes"].(map[string]any)
	for _, m := range []string{flows.MarkerSecondStepHome, flows.MarkerSecondStepApp, flows.MarkerSecondStepAny} {
		attrs[m] = []any{"true"}
	}
	f = &fakeAdmin{user: u, creds: []string{TypeRecoveryCodes, "otp"}}
	w, _ = newWriter(t, f)
	w.UserEvent(t.Context(), otp)
	if len(f.puts) != 0 || !slices.Equal(moves(f), []string{move}) {
		t.Errorf("markers already set: %d PUTs, moves %v, want 0 and one move", len(f.puts), moves(f))
	}
}

// TC-1160-05: a passkey event at a door client on a codes-first account
// moves the codes after the passkey, once.
func TestUserEvent_PasskeyOrdersCodesLast_TC1160_05(t *testing.T) {
	f := &fakeAdmin{user: newUser(), creds: []string{TypeRecoveryCodes, "webauthn-passwordless"}}
	w, _ := newWriter(t, f)
	w.UserEvent(t.Context(), events.UserEvent{Type: "UPDATE_CREDENTIAL", CredentialType: "webauthn-passwordless", ClientID: "rasputin-account", UserID: userID})
	want := http.MethodPost + " " + credsPath + "/" + TypeRecoveryCodes + "-id/moveAfter/webauthn-passwordless-id"
	if got := moves(f); !slices.Equal(got, []string{want}) {
		t.Errorf("moves %v, want [%s]", got, want)
	}
}

// TC-1160-06: an account whose codes already come last is not moved, and
// nothing is logged.
func TestUserEvent_OrderedAccount_TC1160_06(t *testing.T) {
	f := &fakeAdmin{user: newUser(), creds: []string{"otp", TypeRecoveryCodes}}
	w, rec := newWriter(t, f)
	w.UserEvent(t.Context(), events.UserEvent{Type: "UPDATE_TOTP", CredentialType: "otp", ClientID: "rasputin-console", UserID: userID})
	if len(f.posts) != 0 || rec.Text() != "" {
		t.Errorf("%d POSTs, log %q, want none", len(f.posts), rec.Text())
	}
}

// TC-1160-07: a failed credentials read or move logs one order_failed WARN
// per outage, with the status and kind and no user id, and a fresh WARN
// after a recovery.
func TestUserEvent_OrderFails_TC1160_07(t *testing.T) {
	const sentence = "An account's recovery codes could not be put after its second step; the next credential event puts them there."
	for _, c := range []struct{ name, method, path string }{
		{"the read", http.MethodGet, credsPath},
		{"the move", http.MethodPost, credsPath + "/" + TypeRecoveryCodes + "-id/moveAfter/otp-id"},
	} {
		t.Run(c.name, func(t *testing.T) {
			down := true
			f := &fakeAdmin{user: newUser(), creds: []string{TypeRecoveryCodes, "otp"}}
			f.failOn = func(call string) error {
				if down && call == c.method+" "+c.path {
					return &idclient.Error{Op: "admin", Path: c.path, Status: 503, Kind: idclient.ErrUnreachable}
				}
				return nil
			}
			w, rec := newWriter(t, f)
			ev := events.UserEvent{Type: "UPDATE_TOTP", CredentialType: "otp", ClientID: "rasputin-console", UserID: userID}
			w.UserEvent(t.Context(), ev)
			w.UserEvent(t.Context(), ev)
			warns := rec.Matching(slog.LevelWarn, sentence)
			if len(warns) != 1 || len(rec.Records()) != 1 || strings.Contains(rec.Text(), userID) {
				t.Fatalf("%d WARNs, want 1, with no user id:\n%s", len(warns), rec.Text())
			}
			name, _ := logkittest.Attr(warns[0], "event")
			st, _ := logkittest.Attr(warns[0], "status")
			kind, _ := logkittest.Attr(warns[0], "err")
			if name != "identity.markers.order_failed" || st != "503" || kind != fmt.Sprint(idclient.ErrUnreachable) {
				t.Errorf("WARN fields event=%q status=%q err=%q", name, st, kind)
			}
			down = false
			w.UserEvent(t.Context(), ev)
			f.mu.Lock()
			f.creds = []string{TypeRecoveryCodes, "otp"}
			f.mu.Unlock()
			down = true
			w.UserEvent(t.Context(), ev)
			if n := len(rec.Matching(slog.LevelWarn, sentence)); n != 2 || strings.Contains(rec.Text(), userID) {
				t.Errorf("%d WARNs over two outages, want 2, with no user id:\n%s", n, rec.Text())
			}
		})
	}
}

// TC-1160-08: a failed marker write reads no credentials and moves
// nothing; the write_failed WARN stands.
func TestUserEvent_WriteFailsNoMove_TC1160_08(t *testing.T) {
	f := &fakeAdmin{user: newUser(), creds: []string{TypeRecoveryCodes, "otp"}}
	f.failOn = func(call string) error {
		if strings.HasPrefix(call, http.MethodPut+" ") {
			return errors.New("down")
		}
		return nil
	}
	w, rec := newWriter(t, f)
	w.UserEvent(t.Context(), events.UserEvent{Type: "UPDATE_TOTP", CredentialType: "otp", ClientID: "rasputin-console", UserID: userID})
	for _, c := range f.calls {
		if strings.Contains(c, "/credentials") {
			t.Errorf("a failed marker write still called %s", c)
		}
	}
	if len(rec.Matching(slog.LevelWarn, "A sign-in marker could not be written; the next credential event writes it.")) != 1 {
		t.Errorf("no write_failed WARN:\n%s", rec.Text())
	}
}

// TC-1160-09: the credentials read and the move happen in the one hold of
// the accounts lock that the marker write takes.
func TestUserEvent_OrderUnderTheLock_TC1160_09(t *testing.T) {
	f := &fakeAdmin{user: newUser(), creds: []string{TypeRecoveryCodes, "otp"}}
	l := &lockLog{}
	w, _ := newWriter(t, f)
	w.d.Admin, w.d.Lock = loggedAdmin{inner: f, log: l}, l
	w.UserEvent(t.Context(), events.UserEvent{Type: "UPDATE_TOTP", CredentialType: "otp", ClientID: "rasputin-console", UserID: userID})
	got := slices.Clone(l.calls)
	if len(got) < 2 || got[0] != "lock" || got[len(got)-1] != "unlock" ||
		slices.Contains(got[1:len(got)-1], "lock") || slices.Contains(got[1:len(got)-1], "unlock") {
		t.Fatalf("lock turns %v, want one hold", got)
	}
	if got[len(got)-2] != http.MethodPost || !slices.Equal(moves(f), []string{http.MethodPost + " " + credsPath + "/" + TypeRecoveryCodes + "-id/moveAfter/otp-id"}) {
		t.Errorf("calls %v (%v), want the credentials read and the move inside the hold", got, f.calls)
	}
	if i := slices.Index(f.calls, http.MethodGet+" "+credsPath); i < 0 {
		t.Errorf("no credentials read: %v", f.calls)
	}
}
