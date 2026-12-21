package policy

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"
)

// lookupApps answers AppClient from a map, or an error.
type lookupApps struct {
	m   map[string]AppClient
	err error
}

func (l lookupApps) AppClient(_ context.Context, id string) (AppClient, bool, error) {
	a, ok := l.m[id]
	return a, ok, l.err
}

func appService(t *testing.T, apps AppClients) *Service {
	t.Helper()
	th, _ := newThrottle(t)
	svc, err := New(Deps{Table: table(t), Readiness: okReady{}, Throttle: th, AppClients: apps, Actions: NoActionsIssued{},
		Network: closedNetwork{}, Waiting: closedNetwork{}, Removed: noneRemoved{}, Emails: noEmails{}, Now: time.Now, Bindings: pausedSet{}})
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func authReq(client string) Request {
	return Request{Door: App, Route: RouteAuth, Method: http.MethodGet, ClientIDs: []string{client},
		Params: map[string][]string{"response_type": {"code"}}}
}

func tokenReq(client string) Request {
	return Request{Door: App, Route: RouteToken, Method: http.MethodPost, ClientIDs: []string{client},
		Params: map[string][]string{"grant_type": {"authorization_code"}}}
}

// TC-1027-16: an unmaterialized vault-backed client is paused on the auth and
// token routes with 503 apps_paused and its sentence; a public client, and
// the client once materialized, are admitted.
func TestCheck_TC1027_16_SecretPaused(t *testing.T) {
	const sentence = "Signing in to this app is paused while the cluster's secret store is unavailable."
	apps := lookupApps{m: map[string]AppClient{"app-paused": {SecretPaused: true}, "app-public": {}}}
	svc := appService(t, apps)
	for _, r := range []Request{authReq("app-paused"), tokenReq("app-paused")} {
		d := svc.Check(t.Context(), r)
		if d.Allow || d.Status != http.StatusServiceUnavailable || d.Reason != ReasonAppsPaused || d.Sentence != sentence {
			t.Errorf("%s: %+v", r.Route, d)
		}
	}
	for _, r := range []Request{authReq("app-public"), tokenReq("app-public")} {
		if d := svc.Check(t.Context(), r); !d.Allow {
			t.Errorf("public %s refused: %+v", r.Route, d)
		}
	}
	apps.m["app-paused"] = AppClient{}
	if d := svc.Check(t.Context(), authReq("app-paused")); !d.Allow {
		t.Errorf("materialized client refused: %+v", d)
	}
}

// TC-1027-17: a client the lookup does not hold, or a lookup error, is
// refused with client_door; a held one is admitted with its FormPost.
func TestCheck_TC1027_17_LookupFailsClosed(t *testing.T) {
	svc := appService(t, lookupApps{m: map[string]AppClient{"app-held": {FormPost: true}}})
	if d := svc.Check(t.Context(), authReq("app-unheld")); d.Allow || d.Reason != "client_door" {
		t.Errorf("unheld client: %+v", d)
	}
	r := authReq("app-held")
	r.Params["response_mode"] = []string{"form_post"}
	if d := svc.Check(t.Context(), r); !d.Allow {
		t.Errorf("held client with form_post refused: %+v", d)
	}
	broken := appService(t, lookupApps{err: errors.New("db")})
	if d := broken.Check(t.Context(), authReq("app-held")); d.Allow || d.Reason != "client_door" {
		t.Errorf("lookup error: %+v", d)
	}
}

// TC-1027-03 (policy half): VaultSecret refuses whatever the client, door
// table's own included.
func TestCheck_TC1027_03_VaultSecret(t *testing.T) {
	svc := appService(t, lookupApps{m: map[string]AppClient{"app-held": {}}})
	for _, c := range []string{"app-held", "rasputin-account"} {
		r := tokenReq(c)
		r.VaultSecret = true
		if d := svc.Check(t.Context(), r); d.Allow || d.Status != http.StatusBadRequest || d.Reason != ReasonVaultPlaceholder {
			t.Errorf("%s: %+v", c, d)
		}
	}
}
