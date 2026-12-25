package api

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
)

// The "require a second step" setting's routes
// (geekdojo/geekdojo-brain#1167).

// someCreds is an account holding these credential types.
type someCreds []string

func (c someCreds) Credentials(context.Context, string) ([]string, error) { return c, nil }

// setupBody is setup_needed's 409 body.
type setupBody struct {
	Error         string   `json:"error"`
	Code          string   `json:"code"`
	CorrelationID string   `json:"correlationId"`
	Needs         string   `json:"needs"`
	Methods       []string `json:"methods"`
	Launch        string   `json:"launch"`
	RequireMFA    bool     `json:"requireMFA"`
}

// TC-1167-51: POST /api/accounts/jobs with on:true from an account missing
// a requirement answers 409 with the coded error embedded (the sentence,
// setup_needed and a correlation id) and needs, methods, launch and
// requireMFA; INFO accounts.require_mfa.setup_needed carries needs and no
// credential data; with both held, 200 {next}.
func TestAccountJobs_TC1167_51_SetupNeeded(t *testing.T) {
	for _, c := range []struct {
		creds    someCreds
		needs    string
		sentence string
		methods  []string
	}{
		{someCreds{"password"}, "second_step", "Add a passkey, security key or authenticator app to turn this on.",
			[]string{"passkey", "security_key", "authenticator_app"}},
		{someCreds{"password", "webauthn-passwordless"}, "recovery_codes", "Save your recovery codes to turn this on.",
			[]string{"recovery_codes"}},
	} {
		f, sub := accountJobsRoute(t, true)
		kp, err := authz.NewKindPolicy(noAppFacts{})
		if err != nil {
			t.Fatal(err)
		}
		rq, err := accounts.NewRequests(accounts.RequestsDeps{Authorizer: kp, Runner: sub, Held: accounts.NewHeld(), Facts: targetFacts{},
			Credentials: c.creds, Clock: syncedClock{}, Acks: testAcks(t), Log: slog.New(slog.DiscardHandler)})
		if err != nil {
			t.Fatal(err)
		}
		f.srv.SetAccountRequests(rq)
		me := f.authenticateAs(t, "sub-self", "self")
		w := postAccountJob(f, `{"kind":"accounts.set_require_mfa","spec":{"accountId":"sub-self","on":true}}`, me)
		var b setupBody
		if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil {
			t.Fatal(err)
		}
		if w.Code != http.StatusConflict || b.Code != "setup_needed" || b.Error != c.sentence || b.CorrelationID == "" || b.Needs != c.needs ||
			!slices.Equal(b.Methods, c.methods) || b.Launch != "/api/me/sign-in-methods" || !b.RequireMFA {
			t.Errorf("%s: %d %s", c.needs, w.Code, w.Body.String())
		}
		if len(sub.jobs) != 0 {
			t.Errorf("%s: submitted %v", c.needs, sub.jobs)
		}
		recs := f.logs.withAttr("event", "accounts.require_mfa.setup_needed")
		if len(recs) != 1 || recs[0].Level != slog.LevelInfo {
			t.Fatalf("%s: setup_needed records %v", c.needs, recs)
		}
		var needs, cid string
		recs[0].Attrs(func(a slog.Attr) bool {
			switch a.Key {
			case "needs":
				needs = a.Value.String()
			case "correlation_id":
				cid = a.Value.String()
			}
			if strings.Contains(a.Value.String(), "webauthn") || strings.Contains(a.Value.String(), "password") {
				t.Errorf("%s: the record carries credential data: %s", c.needs, a)
			}
			return true
		})
		if needs != c.needs || cid != b.CorrelationID {
			t.Errorf("%s: needs %q, correlation %q", c.needs, needs, cid)
		}
	}
	f, sub := accountJobsRoute(t, true)
	me := f.authenticateAs(t, "sub-self", "self")
	w := postAccountJob(f, `{"kind":"accounts.set_require_mfa","spec":{"accountId":"sub-self","on":true}}`, me)
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"next":"/api/auth/signin?action=accounts.set_require_mfa"}` || len(sub.jobs) != 0 {
		t.Errorf("both held: %d %s", w.Code, w.Body.String())
	}
	w = postAccountJob(f, `{"kind":"accounts.set_require_mfa","spec":{"accountId":"sub-other","on":true}}`, me)
	if e := coded(t, w); w.Code != http.StatusForbidden || e.Code != "job_"+authz.CodeNotYourAccount {
		t.Errorf("another account: %d %+v", w.Code, e)
	}
}

// TC-1167-52: POST /api/me/sign-in-methods with requireMFA hands it to
// PrepareMethod (the codes action asked for); an unknown field is still 400;
// recovery codes with requireMFA from an account holding no second step
// answer the 409 setup_needed body with second_step, holding nothing; an
// authenticator app while the clock is unset is still 409 clock_not_set.
func TestAddSignInMethod_TC1167_52(t *testing.T) {
	f := newAPIFixture(t)
	setup, codes := &fakeSetup{}, &fakeCodes{}
	clock := methodRouteWith(t, f, setup, codes)
	me := f.authenticateAs(t, "sub-alice-1167", "alice")
	if w := postMethod(f, `{"method":"passkey","requireMFA":true}`, me); w.Code != http.StatusOK || codes.ensured != 1 {
		t.Errorf("passkey with requireMFA: %d %s, codes asked %d", w.Code, w.Body.String(), codes.ensured)
	}
	if w := postMethod(f, `{"method":"passkey","requireMFA":false}`, me); w.Code != http.StatusOK || codes.ensured != 1 {
		t.Errorf("passkey without: %d, codes asked %d", w.Code, codes.ensured)
	}
	if w := postMethod(f, `{"method":"passkey","requireMFA":true,"accountId":"x"}`, me); w.Code != http.StatusBadRequest {
		t.Errorf("an unknown field: %d", w.Code)
	}
	setup.setup = auth.Setup{Needs: auth.NeedsSecondStep, Methods: []string{"passkey", "security_key"}}
	w := postMethod(f, `{"method":"recovery_codes","requireMFA":true}`, me)
	var b setupBody
	_ = json.Unmarshal(w.Body.Bytes(), &b)
	if w.Code != http.StatusConflict || b.Code != "setup_needed" || b.Needs != "second_step" || b.Launch != "/api/me/sign-in-methods" ||
		pendingOf(w) != nil {
		t.Errorf("codes with no second step: %d %s", w.Code, w.Body.String())
	}
	clock.synced.Store(false)
	if e := coded(t, postMethod(f, `{"method":"authenticator_app","requireMFA":true}`, me)); e.Code != "clock_not_set" {
		t.Errorf("an authenticator app, clock unset: %+v", e)
	}
}

// TC-1167-44 (the repair reset's confirmation): the person signs in,
// chooses a new password and saves new recovery codes before using the
// console, keeps their roles (geekdojo/geekdojo-brain#1287), and the account
// no longer requires a second step; no passkey, security key or authenticator
// app is named as needed. It is a sentence.
func TestRepairResetNext_TC1167_44(t *testing.T) {
	const want = "They sign in with it, choose a new password and save new recovery codes before they can use the console. " +
		"They keep their roles, and their account no longer requires a second step. This is recorded and raises an alert."
	if sentenceRepairResetNext != want {
		t.Errorf("sentenceRepairResetNext = %q", sentenceRepairResetNext)
	}
	for _, never := range []string{"passkey", "security key", "authenticator app"} {
		if strings.Contains(sentenceRepairResetNext, never) {
			t.Errorf("it names %s", never)
		}
	}
}
