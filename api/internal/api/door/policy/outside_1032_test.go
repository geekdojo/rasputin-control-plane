package policy

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"
)

// recordingApps answers from a map, an error for the ids in errs, and
// records every id it is asked.
type recordingApps struct {
	m     map[string]AppClient
	errs  map[string]bool
	asked []string
}

func (r *recordingApps) AppClient(_ context.Context, id string) (AppClient, bool, error) {
	r.asked = append(r.asked, id)
	if r.errs[id] {
		return AppClient{}, false, errors.New("source down")
	}
	a, ok := r.m[id]
	return a, ok, nil
}

func samlReq(door Kind, issuer string) Request {
	return Request{Door: door, Route: RouteSAML, Method: http.MethodGet, SAMLIssuer: issuer, Params: map[string][]string{}}
}

func joinedService(t *testing.T, catalog, outside AppClients, paused pausedSet) *Service {
	t.Helper()
	th, _ := newThrottle(t)
	svc, err := New(Deps{Table: table(t), Readiness: okReady{}, Throttle: th, AppClients: JoinAppClients(catalog, outside),
		Actions: NoActionsIssued{}, Network: closedNetwork{}, Waiting: closedNetwork{}, Removed: noneRemoved{}, Emails: noEmails{},
		Now: time.Now, Bindings: paused})
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func wantClientDoor(t *testing.T, d Decision, what string) {
	t.Helper()
	if d.Allow || d.Status != http.StatusBadRequest || d.Reason != "client_door" ||
		d.Sentence != "This app doesn't sign in here. Start signing in again from the app." {
		t.Errorf("%s: %+v, want 400 client_door", what, d)
	}
}

// TC-1032-13: the catalog answers first and finally; the outside source is
// asked only after a catalog not-found; either source's error refuses; the
// home door and the door table's own clients ask neither.
func TestJoinAppClients_TC1032_13(t *testing.T) {
	catalog := &recordingApps{m: map[string]AppClient{"app-x": {}}, errs: map[string]bool{"app-err": true}}
	outside := &recordingApps{m: map[string]AppClient{"ext-3": {}, "https://fw.example/saml": {}}, errs: map[string]bool{"ext-err": true}}
	svc := joinedService(t, catalog, outside, pausedSet{})
	ctx := t.Context()
	if d := svc.Check(ctx, authReq("app-x")); !d.Allow {
		t.Errorf("app-x: %+v", d)
	}
	if slices.Contains(outside.asked, "app-x") {
		t.Error("the outside source was asked for a catalog client")
	}
	if d := svc.Check(ctx, authReq("ext-3")); !d.Allow {
		t.Errorf("ext-3: %+v", d)
	}
	if d := svc.Check(ctx, samlReq(App, "https://fw.example/saml")); !d.Allow {
		t.Errorf("the device: %+v", d)
	}
	if !slices.Contains(catalog.asked, "ext-3") || !slices.Contains(catalog.asked, "https://fw.example/saml") {
		t.Errorf("the catalog was not asked first: %v", catalog.asked)
	}
	wantClientDoor(t, svc.Check(ctx, authReq("unknown")), "an unknown client")
	wantClientDoor(t, svc.Check(ctx, authReq("app-err")), "a catalog error")
	wantClientDoor(t, svc.Check(ctx, authReq("ext-err")), "an outside error")
	if slices.Contains(outside.asked, "app-err") {
		t.Error("the outside source was asked after a catalog error")
	}

	catalog.asked, outside.asked = nil, nil
	home := authReq("ext-3")
	home.Door = Home
	wantClientDoor(t, svc.Check(ctx, home), "an outside client at the home door")
	wantClientDoor(t, svc.Check(ctx, samlReq(Home, "https://fw.example/saml")), "a device at the home door")
	for _, own := range table(t).App.Clients {
		_ = svc.Check(ctx, authReq(own))
	}
	if len(catalog.asked)+len(outside.asked) != 0 {
		t.Errorf("a source was asked: catalog %v, outside %v", catalog.asked, outside.asked)
	}

	// The zero wiring: no outside client; catalog answers unchanged.
	zero := joinedService(t, catalog, NoAppClients{}, pausedSet{})
	wantClientDoor(t, zero.Check(ctx, authReq("ext-3")), "ext-3 with no outside source")
	if d := zero.Check(ctx, authReq("app-x")); !d.Allow {
		t.Errorf("app-x with no outside source: %+v", d)
	}
}

// TC-1032-14 (the policy half): an unreadable SAML request, an issuer that
// doesn't belong or whose source errors, and a paused issuer are refused; a
// ready device passes; the descriptor reads no client.
func TestSAMLRoute_TC1032_14(t *testing.T) {
	outside := &recordingApps{m: map[string]AppClient{"https://fw.example/saml": {}, "https://strict.example/saml": {}},
		errs: map[string]bool{"https://err.example/saml": true}}
	catalog := &recordingApps{m: map[string]AppClient{}}
	svc := joinedService(t, catalog, outside, pausedSet{"https://strict.example/saml": true})
	ctx := t.Context()
	bad := samlReq(App, "")
	bad.SAMLErr = errors.New("unreadable")
	for _, r := range []Request{bad, samlReq(App, "")} {
		d := svc.Check(ctx, r)
		if d.Allow || d.Status != http.StatusBadRequest || d.Reason != "saml_request" || d.Sentence != "This sign-in request can't be read." {
			t.Errorf("an unreadable request: %+v", d)
		}
	}
	// An adding device is not found by the outside source (R118 answers ready only).
	for _, issuer := range []string{"https://none.example/saml", "https://adding.example/saml", "https://err.example/saml"} {
		wantClientDoor(t, svc.Check(ctx, samlReq(App, issuer)), issuer)
	}
	if d := svc.Check(ctx, samlReq(App, "https://fw.example/saml")); !d.Allow {
		t.Errorf("a ready device: %+v", d)
	}
	d := svc.Check(ctx, samlReq(App, "https://strict.example/saml"))
	if d.Allow || d.Status != http.StatusServiceUnavailable || d.Reason != ReasonClientPaused || d.Sentence != sentenceClientPaused {
		t.Errorf("a paused device: %+v", d)
	}
	outside.asked, catalog.asked = nil, nil
	desc := Request{Door: App, Route: RouteSAMLDescriptor, Method: http.MethodGet, Params: map[string][]string{}}
	if d := svc.Check(ctx, desc); !d.Allow || len(outside.asked)+len(catalog.asked) != 0 {
		t.Errorf("the descriptor: %+v, asked %v %v", d, outside.asked, catalog.asked)
	}
}

// TC-1032-38 (the door leg) and TC-1032-39 (the join leg): an outside
// source that errors for one id refuses only that id, at RouteSAML and at
// RouteAuth; an id the catalog holds is never asked of the outside source.
func TestOneBadRow_TC1032_38_39(t *testing.T) {
	catalog := &recordingApps{m: map[string]AppClient{"app-X": {}}}
	outside := &recordingApps{m: map[string]AppClient{"https://fw.example/saml": {}, "ext-1": {}, "app-X": {}},
		errs: map[string]bool{"https://bad.example/saml": true}}
	svc := joinedService(t, catalog, outside, pausedSet{})
	ctx := t.Context()
	wantClientDoor(t, svc.Check(ctx, samlReq(App, "https://bad.example/saml")), "the bad row at RouteSAML")
	wantClientDoor(t, svc.Check(ctx, authReq("https://bad.example/saml")), "the bad row at RouteAuth")
	if d := svc.Check(ctx, samlReq(App, "https://fw.example/saml")); !d.Allow {
		t.Errorf("the device beside the bad row: %+v", d)
	}
	if d := svc.Check(ctx, authReq("ext-1")); !d.Allow {
		t.Errorf("the server beside the bad row: %+v", d)
	}
	outside.asked = nil
	a, ok, err := JoinAppClients(catalog, outside).AppClient(ctx, "app-X")
	if !ok || err != nil || a != (AppClient{}) || len(outside.asked) != 0 {
		t.Errorf("app-X: %+v %v %v, outside asked %v", a, ok, err, outside.asked)
	}
}
