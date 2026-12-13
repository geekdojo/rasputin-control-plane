package profile

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// fakeUsers is one account's person and credentials, by sub.
type fakeUsers struct {
	people  map[string]accounts.Person
	creds   map[string][]accounts.Credential
	readErr error
	listErr error
}

func (f *fakeUsers) Read(_ context.Context, sub string) (accounts.Person, error) {
	return f.people[sub], f.readErr
}

func (f *fakeUsers) CredentialList(_ context.Context, sub string) ([]accounts.Credential, error) {
	return f.creds[sub], f.listErr
}

type fakeHistory struct {
	evs   []events.UserEvent
	err   error
	calls int
}

func (f *fakeHistory) ForUser(context.Context, string, []string, int) ([]events.UserEvent, error) {
	f.calls++
	return f.evs, f.err
}

type fakeSessions map[string]int

func (f fakeSessions) CountBySub(_ context.Context, sub string) (int, error) { return f[sub], nil }

type clock bool

func (c clock) Synced(context.Context) bool { return bool(c) }

// doorOf is the door table's rule: the console is home, the account client
// the app door, anything else no door.
func doorOf(client string) (flows.Door, bool) {
	switch client {
	case flows.ConsoleClient:
		return flows.DoorHome, true
	case "rasputin-account":
		return flows.DoorApp, true
	}
	return "", false
}

func newReader(t *testing.T, u *fakeUsers, h *fakeHistory) (*Reader, *logkittest.Recorder) {
	t.Helper()
	log, rec := logkittest.New()
	r, err := New(Deps{Accounts: u, Credentials: u, History: h, DoorOf: doorOf, Sessions: fakeSessions{"A": 2}, Clock: clock(true), Log: log})
	if err != nil {
		t.Fatal(err)
	}
	return r, rec
}

var alice = auth.Principal{Sub: "A"}

func cred(id, typ string) accounts.Credential {
	return accounts.Credential{ID: id, Type: typ, UserLabel: "label-" + id, CreatedDate: 7}
}

func byID(cs []Credential) map[string]Credential {
	m := map[string]Credential{}
	for _, c := range cs {
		m[c.ID] = c
	}
	return m
}

// The Reader refuses a missing collaborator, and Account reads the
// caller's own facts.
func TestReader_NewAndAccount(t *testing.T) {
	if _, err := New(Deps{}); err == nil {
		t.Error("New accepted no collaborators")
	}
	u := &fakeUsers{people: map[string]accounts.Person{"A": {Username: "alice", DisplayName: "Alice", Email: "a@example.invalid", RequireMFA: true}}}
	r, _ := newReader(t, u, &fakeHistory{})
	a, err := r.Account(t.Context(), alice)
	if err != nil || a != (Account{Name: "alice", DisplayName: "Alice", Email: "a@example.invalid", RequireMFA: true, ClockSet: true, Browsers: 2}) {
		t.Errorf("Account = %+v, %v", a, err)
	}
	u.readErr = errors.New("down")
	var re *ReadError
	if _, err := r.Account(t.Context(), alice); !errors.As(err, &re) || re.Cause != "account" {
		t.Errorf("a failed read: %v, want a ReadError naming account", err)
	}
}

// TC-319-03: a passkey's where is the door of the client its newest
// registration event names: home, app, unknown for a client no door serves,
// unknown with no event; the password, authenticator app and codes carry
// none.
func TestReader_TC319_03_Where(t *testing.T) {
	u := &fakeUsers{people: map[string]accounts.Person{"A": {}}, creds: map[string][]accounts.Credential{"A": {
		cred("pw", "password"), cred("home", "webauthn-passwordless"), cred("app", "webauthn-passwordless"),
		cred("other", "webauthn"), cred("none", "webauthn-passwordless"), cred("otp", "otp"), cred("codes", "recovery-authn-codes"),
	}}}
	at := func(ms int64) time.Time { return time.UnixMilli(ms) }
	h := &fakeHistory{evs: []events.UserEvent{
		{Type: "UPDATE_CREDENTIAL", ClientID: flows.ConsoleClient, CredentialID: "home", Time: at(10)},
		// The newest registration of "app" names the app door; an older one
		// named home.
		{Type: "UPDATE_CREDENTIAL", ClientID: "rasputin-account", CredentialID: "app", Time: at(30)},
		{Type: "UPDATE_CREDENTIAL", ClientID: flows.ConsoleClient, CredentialID: "app", Time: at(20)},
		{Type: "UPDATE_CREDENTIAL", ClientID: "immich", CredentialID: "other", Time: at(10)},
		{Type: "UPDATE_CREDENTIAL", ClientID: flows.ConsoleClient, CredentialID: "otp", Time: at(10)},
	}}
	r, _ := newReader(t, u, h)
	cs, err := r.Credentials(t.Context(), alice)
	if err != nil {
		t.Fatal(err)
	}
	got := byID(cs)
	for id, want := range map[string]string{"home": WhereHome, "app": WhereApp, "other": WhereUnknown, "none": WhereUnknown,
		"pw": "", "otp": "", "codes": ""} {
		if got[id].Where != want {
			t.Errorf("%s: where %q, want %q", id, got[id].Where, want)
		}
	}
}

// TC-319-04: "used" is the newest LOGIN naming the credential; a credential
// no sign-in names has no usedAt, and a failed sign-in never counts.
func TestReader_TC319_04_UsedAt(t *testing.T) {
	u := &fakeUsers{people: map[string]accounts.Person{"A": {}}, creds: map[string][]accounts.Credential{"A": {
		cred("pk", "webauthn-passwordless"), cred("idle", "webauthn"),
	}}}
	h := &fakeHistory{evs: []events.UserEvent{
		{Type: "LOGIN", CredentialID: "pk", Time: time.UnixMilli(1000)},
		{Type: "LOGIN", CredentialID: "pk", Time: time.UnixMilli(5000)},
		{Type: "LOGIN"},
		{Type: "LOGIN", CredentialID: "idle", Error: "invalid_user_credentials", Time: time.UnixMilli(9000)},
	}}
	r, _ := newReader(t, u, h)
	cs, _ := r.Credentials(t.Context(), alice)
	got := byID(cs)
	if got["pk"].UsedAt == nil || *got["pk"].UsedAt != 5000 {
		t.Errorf("pk usedAt %v, want 5000", got["pk"].UsedAt)
	}
	if got["idle"].UsedAt != nil {
		t.Errorf("idle usedAt %v, want none", *got["idle"].UsedAt)
	}
}

// TC-319-05: the codes' counts from either spelling; none when the data
// doesn't parse. No history is read when there is no passkey or security
// key.
func TestReader_TC319_05_Codes(t *testing.T) {
	u := &fakeUsers{people: map[string]accounts.Person{"A": {}}, creds: map[string][]accounts.Credential{"A": {
		{ID: "a", Type: "recovery-authn-codes", CredentialData: `{"remaining":4,"total":12}`},
		{ID: "b", Type: "recovery-authn-codes", CredentialData: `{"remainingCodes":3,"totalCodes":10}`},
		{ID: "c", Type: "recovery-authn-codes", CredentialData: `not json`},
	}}}
	h := &fakeHistory{}
	r, _ := newReader(t, u, h)
	cs, _ := r.Credentials(t.Context(), alice)
	got := byID(cs)
	if a := got["a"]; a.Remaining == nil || *a.Remaining != 4 || *a.Total != 12 {
		t.Errorf("a: %+v", a)
	}
	if b := got["b"]; b.Remaining == nil || *b.Remaining != 3 || *b.Total != 10 {
		t.Errorf("b: %+v", b)
	}
	if c := got["c"]; c.Remaining != nil || c.Total != nil {
		t.Errorf("c: %+v", c)
	}
	if h.calls != 0 {
		t.Errorf("%d history reads with no passkey", h.calls)
	}
}

// TC-319-02 (the reader's part): each type's kind, an unknown type left
// out, and no credential data in the JSON.
func TestReader_TC319_02_Kinds(t *testing.T) {
	u := &fakeUsers{people: map[string]accounts.Person{"A": {}}, creds: map[string][]accounts.Credential{"A": {
		cred("1", "password"), cred("2", "webauthn-passwordless"), cred("3", "webauthn"), cred("4", "otp"),
		{ID: "5", Type: "recovery-authn-codes", CredentialData: `{"remaining":1,"total":2,"hashedSaltedValue":"SECRET-DATA"}`},
		cred("6", "kerberos"),
	}}}
	r, _ := newReader(t, u, &fakeHistory{})
	cs, _ := r.Credentials(t.Context(), alice)
	var kinds []string
	for _, c := range cs {
		kinds = append(kinds, c.Kind)
	}
	if strings.Join(kinds, ",") != "password,passkey,security_key,authenticator_app,recovery_codes" {
		t.Errorf("kinds %v", kinds)
	}
	b, _ := json.Marshal(cs)
	if strings.Contains(string(b), "credentialData") || strings.Contains(string(b), "SECRET-DATA") {
		t.Errorf("the list holds credential data: %s", b)
	}
}

// TC-319-06 (the reader's part): a failed history read leaves where and
// usedAt out (never "unknown") and writes exactly one WARN with its kind,
// naming no label or credential id.
func TestReader_TC319_06_HistoryFails(t *testing.T) {
	u := &fakeUsers{people: map[string]accounts.Person{"A": {}}, creds: map[string][]accounts.Credential{"A": {cred("pk-id-9", "webauthn-passwordless")}}}
	r, rec := newReader(t, u, &fakeHistory{err: errors.New("events: read: GET /users/A: down")})
	cs, err := r.Credentials(t.Context(), alice)
	if err != nil || len(cs) != 1 || cs[0].Where != "" || cs[0].UsedAt != nil {
		t.Fatalf("Credentials = %+v, %v", cs, err)
	}
	var n int
	for _, w := range rec.Records() {
		if v, _ := logkittest.Attr(w, "event"); v == "profile.history_unread" {
			n++
			if k, ok := logkittest.Attr(w, "kind"); !ok || k == "" {
				t.Error("the WARN has no kind")
			}
		}
		text := w.Message
		w.Attrs(func(a slog.Attr) bool { text += " " + a.Value.String(); return true })
		if strings.Contains(text, "pk-id-9") || strings.Contains(text, "label-") {
			t.Errorf("a record names the credential: %s", text)
		}
	}
	if n != 1 {
		t.Errorf("%d history_unread records, want 1", n)
	}
}

// TC-319-58: removable and removeRefusal are the Job's own rule
// (accounts.RemoveRefusal) on the same facts, for each require-MFA case.
func TestReader_TC319_58_OneRemovalRule(t *testing.T) {
	keepCodes := "This account requires a second step, so it keeps its recovery codes. Turn that setting off first to remove them."
	keepLast := "This account requires a second step, so it keeps at least one passkey, security key or authenticator app. Turn that setting off first to remove this one."
	password := "Your password can't be removed. Change it instead."
	for _, c := range []struct {
		name       string
		requireMFA bool
		creds      []accounts.Credential
		target     string
		want       string
	}{
		{"off", false, []accounts.Credential{cred("otp", "otp"), cred("codes", "recovery-authn-codes")}, "otp", ""},
		{"off, the codes", false, []accounts.Credential{cred("otp", "otp"), cred("codes", "recovery-authn-codes")}, "codes", ""},
		{"on, the codes", true, []accounts.Credential{cred("otp", "otp"), cred("codes", "recovery-authn-codes")}, "codes", keepCodes},
		{"on, the last second step", true, []accounts.Credential{cred("otp", "otp"), cred("codes", "recovery-authn-codes")}, "otp", keepLast},
		{"on, two second steps", true, []accounts.Credential{cred("otp", "otp"), cred("pk", "webauthn"), cred("codes", "recovery-authn-codes")}, "pk", ""},
		{"the password", false, []accounts.Credential{cred("pw", "password")}, "pw", password},
	} {
		t.Run(c.name, func(t *testing.T) {
			u := &fakeUsers{people: map[string]accounts.Person{"A": {RequireMFA: c.requireMFA}}, creds: map[string][]accounts.Credential{"A": c.creds}}
			r, _ := newReader(t, u, &fakeHistory{})
			cs, err := r.Credentials(t.Context(), alice)
			if err != nil {
				t.Fatal(err)
			}
			got := byID(cs)[c.target]
			if got.Removable != (c.want == "") || got.RemoveRefusal != c.want {
				t.Errorf("removable %v %q, want refusal %q", got.Removable, got.RemoveRefusal, c.want)
			}
			var typ string
			for _, cr := range c.creds {
				if cr.ID == c.target {
					typ = cr.Type
				}
			}
			if _, s := accounts.RemoveRefusal(typ, c.creds, c.requireMFA); s != got.RemoveRefusal {
				t.Errorf("the Job's rule says %q, the reader %q", s, got.RemoveRefusal)
			}
		})
	}
}
