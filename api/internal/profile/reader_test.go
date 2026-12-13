package profile

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strconv"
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

// webauthnCred is a passkey or security key whose credentialData holds
// credentialId, the raw WebAuthn id in standard base64, as the identity
// service stores it (WebAuthnCredentialProvider.java:131).
func webauthnCred(id, typ, stdID string) accounts.Credential {
	c := cred(id, typ)
	c.CredentialData = `{"credentialId":"` + stdID + `","counter":0}`
	return c
}

// TC-319-03: a passkey's where is the door of the client its newest
// UPDATE_CREDENTIAL event names, matched by the raw WebAuthn id: the
// event's public_key_credential_id (base64url, padded or not) decoded
// against credentialData's credentialId (standard base64) decoded. Home,
// app, unknown for a client no door serves, unknown with no event, and
// unknown when the data does not parse; the password, authenticator app
// and codes carry none.
func TestReader_TC319_03_Where(t *testing.T) {
	u := &fakeUsers{people: map[string]accounts.Person{"A": {}}, creds: map[string][]accounts.Credential{"A": {
		cred("pw", "password"),
		// fb ff 01: "+/8B" stored, "-_8B" in the event (base64 against
		// base64url).
		webauthnCred("home", "webauthn-passwordless", "+/8B"),
		// fa ef be 02: "+u++Ag==" stored; the events carry "-u--Ag" with no
		// padding and "-u--Ag==" with it.
		webauthnCred("app", "webauthn-passwordless", "+u++Ag=="),
		webauthnCred("other", "webauthn", "//4="),
		webauthnCred("none", "webauthn-passwordless", "D7/wECA="),
		{ID: "bad", Type: "webauthn-passwordless", CredentialData: "not json"},
		cred("otp", "otp"), cred("codes", "recovery-authn-codes"),
	}}}
	at := func(ms int64) time.Time { return time.UnixMilli(ms) }
	h := &fakeHistory{evs: []events.UserEvent{
		{Type: "UPDATE_CREDENTIAL", ClientID: flows.ConsoleClient, PublicKeyCredentialID: "-_8B", Time: at(10)},
		// The newest registration of "app" names the app door; an older one
		// named home.
		{Type: "UPDATE_CREDENTIAL", ClientID: "rasputin-account", PublicKeyCredentialID: "-u--Ag", Time: at(30)},
		{Type: "UPDATE_CREDENTIAL", ClientID: flows.ConsoleClient, PublicKeyCredentialID: "-u--Ag==", Time: at(20)},
		{Type: "UPDATE_CREDENTIAL", ClientID: "immich", PublicKeyCredentialID: "__4", Time: at(10)},
		// The record id is never the match: an event naming "none" by it
		// leaves "none" unknown.
		{Type: "UPDATE_CREDENTIAL", ClientID: flows.ConsoleClient, PublicKeyCredentialID: "none", Time: at(10)},
		{Type: "UPDATE_CREDENTIAL", ClientID: flows.ConsoleClient, Time: at(10)},
	}}
	r, rec := newReader(t, u, h)
	cs, err := r.Credentials(t.Context(), alice)
	if err != nil {
		t.Fatal(err)
	}
	got := byID(cs)
	for id, want := range map[string]string{"home": WhereHome, "app": WhereApp, "other": WhereUnknown, "none": WhereUnknown,
		"bad": WhereUnknown, "pw": "", "otp": "", "codes": ""} {
		if got[id].Where != want {
			t.Errorf("%s: where %q, want %q", id, got[id].Where, want)
		}
	}
	if n := len(rec.Records()); n != 0 {
		t.Errorf("%d log records, want none: no match and data that does not parse are not errors", n)
	}
	body, _ := json.Marshal(cs)
	for _, s := range []string{"credentialData", "credentialId", "+/8B", "-_8B", "+u++Ag", "-u--Ag"} {
		if strings.Contains(string(body), s) {
			t.Errorf("the list holds %q: %s", s, body)
		}
	}
}

// TC-319-04: "used" is the newest successful WebAuthn sign-in whose WebAuthn
// id is the credential's, padded or not and base64url against the stored
// standard base64; a credential no sign-in matches has no usedAt, a failed
// sign-in never counts, a passkey whose data does not parse is never used,
// and the LOGIN that ends the sign-in in which a passkey was registered
// (its id, no web_authn_authenticator_user_verification_checked) is not a
// use: pk's newer one would make it 8000, idle's would give it one.
func TestReader_TC319_04_UsedAt(t *testing.T) {
	u := &fakeUsers{people: map[string]accounts.Person{"A": {}}, creds: map[string][]accounts.Credential{"A": {
		webauthnCred("pk", "webauthn-passwordless", "+u++Ag=="), webauthnCred("idle", "webauthn", "+/8B"),
		{ID: "bad", Type: "webauthn-passwordless", CredentialData: `{"credentialId":"%%%"}`},
	}}}
	h := &fakeHistory{evs: []events.UserEvent{
		{Type: "LOGIN", PublicKeyCredentialID: "-u--Ag==", WebAuthnSignIn: true, Time: time.UnixMilli(1000)},
		{Type: "LOGIN", PublicKeyCredentialID: "-u--Ag", WebAuthnSignIn: true, Time: time.UnixMilli(5000)},
		{Type: "LOGIN", WebAuthnSignIn: true, Time: time.UnixMilli(7000)},
		// The registering sign-in's LOGIN names the new key but is no use of it.
		{Type: "LOGIN", PublicKeyCredentialID: "-u--Ag", Time: time.UnixMilli(8000)},
		{Type: "LOGIN", PublicKeyCredentialID: "-_8B", Time: time.UnixMilli(8500)},
		{Type: "LOGIN", PublicKeyCredentialID: "-_8B", WebAuthnSignIn: true, Error: "invalid_user_credentials", Time: time.UnixMilli(9000)},
		{Type: "LOGIN", PublicKeyCredentialID: "%%%", WebAuthnSignIn: true, Time: time.UnixMilli(9500)},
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
	if got["bad"].UsedAt != nil || got["bad"].Where != WhereUnknown {
		t.Errorf("bad: where %q, usedAt %v; want unknown and none", got["bad"].Where, got["bad"].UsedAt)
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

// TC-330-04: Low is set on the recovery codes alone, only with "require
// MFA" on and 2 or fewer left; it clears on the read after new codes, and
// the JSON leaves the key out when it is false. The reader reads no role,
// so an opted-in household member (no console role, no app level) gets it
// the same.
func TestReader_TC330_04_CodesLow(t *testing.T) {
	codes := func(rem int) accounts.Credential {
		c := cred("codes", "recovery-authn-codes")
		c.CredentialData = `{"remainingCodes":` + strconv.Itoa(rem) + `,"totalCodes":12}`
		return c
	}
	read := func(t *testing.T, p accounts.Person, rem int) map[string]Credential {
		t.Helper()
		u := &fakeUsers{people: map[string]accounts.Person{"A": p}, creds: map[string][]accounts.Credential{"A": {
			cred("pw", "password"), webauthnCred("pk", "webauthn-passwordless", "AQID"), codes(rem)}}}
		r, _ := newReader(t, u, &fakeHistory{})
		cs, err := r.Credentials(t.Context(), alice)
		if err != nil {
			t.Fatal(err)
		}
		return byID(cs)
	}
	lowKey := func(t *testing.T, c Credential) bool {
		t.Helper()
		b, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Contains(string(b), `"low"`)
	}
	on := accounts.Person{Username: "alice", RequireMFA: true}
	got := read(t, on, 2)
	if !got["codes"].Low || !lowKey(t, got["codes"]) {
		t.Errorf("on, 2 left: %+v", got["codes"])
	}
	for _, id := range []string{"pw", "pk"} {
		if got[id].Low || lowKey(t, got[id]) {
			t.Errorf("%s carries low: %+v", id, got[id])
		}
	}
	for name, c := range map[string]Credential{
		"off, 2 left":   read(t, accounts.Person{Username: "alice"}, 2)["codes"],
		"on, 3 left":    read(t, on, 3)["codes"],
		"on, new codes": read(t, on, 12)["codes"],
	} {
		if c.Low || lowKey(t, c) {
			t.Errorf("%s: %+v", name, c)
		}
	}
	household := accounts.Person{Username: "kid", RequireMFA: true, AppRole: ""}
	if c := read(t, household, 2)["codes"]; !c.Low {
		t.Errorf("an opted-in household member, 2 left: %+v", c)
	}
}
