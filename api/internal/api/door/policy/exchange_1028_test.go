package policy

import (
	"context"
	"errors"
	"testing"
	"time"
)

// recordedExchanges records each FirstExchange.
type recordedExchanges struct {
	got []string
	err error
}

func (r *recordedExchanges) FirstExchange(_ context.Context, client string) error {
	r.got = append(r.got, client)
	return r.err
}

// TC-1028-09: an admitted app-door code exchange by an app client names its
// client in Exchange, whether the client id came in Basic or in the form; a
// refresh, the door table's own client, the home door and every refusal name
// none; Exchanged forwards to Exchanges, and with none records nothing.
func TestCheck_Exchange_TC1028_09(t *testing.T) {
	apps := lookupApps{m: map[string]AppClient{"app-held": {}, "app-paused": {SecretPaused: true}}}
	svc := appService(t, apps)
	basic := tokenReq("")
	basic.ClientIDs, basic.HasBasic, basic.BasicUser = nil, true, "app-held"
	for name, r := range map[string]Request{"form": tokenReq("app-held"), "basic": basic} {
		if d := svc.Check(t.Context(), r); !d.Allow || d.Exchange != "app-held" {
			t.Errorf("%s: %+v, want Exchange app-held", name, d)
		}
	}
	refresh := tokenReq("app-held")
	refresh.Params["grant_type"] = []string{"refresh_token"}
	home := tokenReq("rasputin-console")
	home.Door = Home
	vault := tokenReq("app-held")
	vault.VaultSecret = true
	repeated := tokenReq("app-held")
	repeated.Params["grant_type"] = []string{"authorization_code", "authorization_code"}
	wrongDoor := tokenReq("app-held")
	wrongDoor.Door = Home
	for name, c := range map[string]struct {
		r     Request
		allow bool
	}{
		"refresh_token":     {refresh, true},
		"rasputin-account":  {tokenReq("rasputin-account"), true},
		"home door":         {home, true},
		"wrong door":        {wrongDoor, false},
		"vault placeholder": {vault, false},
		"apps paused":       {tokenReq("app-paused"), false},
		"repeated":          {repeated, false},
	} {
		d := svc.Check(t.Context(), c.r)
		if d.Allow != c.allow || d.Exchange != "" {
			t.Errorf("%s: allow %t exchange %q (%+v), want allow %t and no exchange", name, d.Allow, d.Exchange, d, c.allow)
		}
	}

	if err := svc.Exchanged(t.Context(), "app-held"); err != nil {
		t.Errorf("Exchanged with no Exchanges: %v, want nil", err)
	}
	rec := &recordedExchanges{err: errors.New("db")}
	th, _ := newThrottle(t)
	wired, err := New(Deps{Table: table(t), Readiness: okReady{}, Throttle: th, AppClients: apps, Actions: NoActionsIssued{},
		Network: closedNetwork{}, Waiting: closedNetwork{}, Removed: noneRemoved{}, Emails: noEmails{}, Now: time.Now,
		Bindings: pausedSet{}, Exchanges: rec})
	if err != nil {
		t.Fatal(err)
	}
	if err := wired.Exchanged(t.Context(), "app-held"); err == nil || len(rec.got) != 1 || rec.got[0] != "app-held" {
		t.Errorf("Exchanged: %v, recorded %v; want the error and app-held once", err, rec.got)
	}
}
