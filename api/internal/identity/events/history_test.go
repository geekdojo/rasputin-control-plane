package events

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
)

// pathAdmin records each path and answers body, or err.
type pathAdmin struct {
	paths []string
	body  string
	err   error
}

func (a *pathAdmin) Admin(_ context.Context, method, path string, _, out any) (idclient.Response, error) {
	a.paths = append(a.paths, method+" "+path)
	if a.err != nil {
		return idclient.Response{}, a.err
	}
	return idclient.Response{Status: 200}, json.Unmarshal([]byte(a.body), out)
}

// historyFixture is two stored user events as Keycloak 26.8.2's events
// endpoint returns them, newest first: a passkey sign-in and the
// registration that stored it, each naming the raw WebAuthn credential id
// in public_key_credential_id (base64url) and carrying no credential_id
// (WebAuthnAuthenticator.java:280-281, WebAuthnRegister.java:347-350). Only
// the sign-in carries web_authn_authenticator_user_verification_checked,
// here "false" (the authenticator did not verify the user), which is still
// a WebAuthn sign-in; the registration carries its label and aaguid.
const historyFixture = `[
 {"id":"e2","time":2000,"type":"LOGIN","clientId":"rasputin-console","userId":"u/1",
  "details":{"credential_type":"webauthn-passwordless","public_key_credential_id":"-_8A",
   "web_authn_authenticator_user_verification_checked":"false"}},
 {"id":"e1","time":1000,"type":"UPDATE_CREDENTIAL","clientId":"rasputin-account","userId":"u/1",
  "details":{"credential_type":"webauthn-passwordless","public_key_credential_id":"-_8A",
   "public_key_credential_label":"key","public_key_credential_aaguid":"00000000-0000-0000-0000-000000000000"}}]`

// TC-319-21: ForUser(sub, [LOGIN, UPDATE_CREDENTIAL], 100) asks for exactly
// the person's events of those types, the sub escaped, and parses each
// event's public_key_credential_id into PublicKeyCredentialID, as sent, and
// marks the event carrying web_authn_authenticator_user_verification_checked,
// whatever its value, as a WebAuthn sign-in; a read error is returned and never names the sub; bad arguments read
// nothing.
func TestHistory_TC319_21_ForUser(t *testing.T) {
	a := &pathAdmin{body: historyFixture}
	h, err := NewHistory(a, "rasputin")
	if err != nil {
		t.Fatal(err)
	}
	evs, err := h.ForUser(t.Context(), "u/1 x", []string{"LOGIN", "UPDATE_CREDENTIAL"}, 100)
	if err != nil {
		t.Fatal(err)
	}
	const want = "GET /admin/realms/rasputin/events?user=u%2F1+x&type=LOGIN&type=UPDATE_CREDENTIAL&max=100"
	if len(a.paths) != 1 || a.paths[0] != want {
		t.Fatalf("paths %v, want [%s]", a.paths, want)
	}
	if len(evs) != 2 || evs[0].Type != "LOGIN" || evs[0].PublicKeyCredentialID != "-_8A" || evs[1].Type != "UPDATE_CREDENTIAL" ||
		evs[1].PublicKeyCredentialID != "-_8A" || evs[1].ClientID != "rasputin-account" || !evs[0].Time.Equal(time.UnixMilli(2000)) ||
		!evs[0].WebAuthnSignIn || evs[1].WebAuthnSignIn {
		t.Errorf("events %+v", evs)
	}

	a.err = errors.New("GET /admin/realms/rasputin/events?user=u%2F1: unreachable")
	if _, err := h.ForUser(t.Context(), "u-2", []string{"LOGIN"}, 1); err == nil {
		t.Error("a failed read was not returned")
	} else if strings.Contains(err.Error(), "u-2") {
		t.Errorf("the error names the sub: %v", err)
	}
	n := len(a.paths)
	for _, c := range []struct {
		sub   string
		types []string
		limit int
	}{{"", []string{"LOGIN"}, 1}, {"u", nil, 1}, {"u", []string{"LOGIN"}, 0}} {
		if _, err := h.ForUser(t.Context(), c.sub, c.types, c.limit); err == nil {
			t.Errorf("ForUser(%q, %v, %d) read", c.sub, c.types, c.limit)
		}
	}
	if len(a.paths) != n {
		t.Error("bad arguments made a read")
	}
	if _, err := NewHistory(nil, "rasputin"); err == nil {
		t.Error("NewHistory accepted a nil admin")
	}
	if _, err := NewHistory(a, ""); err == nil {
		t.Error("NewHistory accepted an empty realm")
	}
}

// eventSink keeps each user event whole.
type eventSink struct {
	mu  sync.Mutex
	got []UserEvent
}

func (s *eventSink) UserEvent(_ context.Context, e UserEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.got = append(s.got, e)
}

// TC-319-21: the drain's UserEvent carries the public_key_credential_id
// detail too; an event with only a credential_id detail carries none.
func TestDrainer_TC319_21_PublicKeyCredentialID(t *testing.T) {
	r := newRig(t)
	sink := &eventSink{}
	d, err := New(Deps{Admin: r.admin, Marks: r.marks, Signal: NewSignal(r.clock.now), Realm: "rasputin",
		UserSinks: []UserSink{sink}, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	reg := userRep{ID: "r1", Time: 1000, Type: "UPDATE_CREDENTIAL", ClientID: "rasputin-console", UserID: "u1",
		Details: map[string]string{"credential_type": "webauthn", "public_key_credential_id": "AQID"}}
	other := userRep{ID: "r2", Time: 1500, Type: "UPDATE_CREDENTIAL", ClientID: "rasputin-console", UserID: "u1",
		Details: map[string]string{"credential_id": "record-id"}}
	r.admin.add(reg, other, ev("plain", 2000))
	d.pass(t.Context())
	if len(sink.got) != 3 || sink.got[0].PublicKeyCredentialID != "AQID" || sink.got[0].CredentialType != "webauthn" ||
		sink.got[1].PublicKeyCredentialID != "" || sink.got[2].PublicKeyCredentialID != "" {
		t.Errorf("delivered %+v", sink.got)
	}
}
