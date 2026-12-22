package apps

// The administrators-first window's reopen (geekdojo/geekdojo-brain#1028,
// Identity 7.4; app-sso.md §6).
//
// An app whose tile makes its first user its administrator starts with its
// window open: its client is bound to the administrators-first flow until the
// app door sees the client's first successful code exchange (FirstExchange).
// app.sso_reopen_window opens the window again, for an app that did not make
// its first administrator. It runs two steps, in this order (F-1028-03):
//
//  1. reopen: write the client bound administrators-first, then clear the
//     fact. Between the two the realm is stricter than wanted, which pauses
//     nothing and already refuses user.
//  2. sso_client: render the same client again and record its hash.
//
// A reopen that fails part-way never leaves the client looser than before,
// but it can leave the realm ahead of what the api wants (F-1028-08). If the
// client write fails part-way (EnsureAppClient's client PUT lands before its
// scope, mapper and read-back steps), or the fact write fails after it, the
// realm holds the administrators-first binding while the api still wants the
// app-client one, and the stored hash still equals the desired one, so the
// sweep sees nothing to do. The identity converger does: the write's admin
// event makes it re-read the realm, which finds the binding differ with an
// unchanged hash and reads Drifted. That raises the "sign-in rules differ"
// alert, locks administrator tools and pauses every other app whose window is
// open, until converge's next run puts the app-client binding back (about a
// minute). The client stays stricter throughout, and the administrator
// retries the reopen.

import (
	"encoding/json"
	"fmt"
	"log/slog"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// SSOReopenWindowKind is the reopen's job kind, appTier like the other app
// sagas (authz's kind table).
const SSOReopenWindowKind = "app.sso_reopen_window"

// SSOReopenSpec is an app.sso_reopen_window job's spec.
type SSOReopenSpec struct {
	AppID string `json:"appId"`
}

const (
	errReopenNoSSO      ssoRefusal = "This app doesn't sign people in with a Rasputin account, so there is no window to reopen."
	errReopenNotFirst   ssoRefusal = "This app doesn't make its first user its administrator, so there is no window to reopen."
	errReopenOff        ssoRefusal = "This app's sign-in is off, so there is no window to reopen."
	errReopenNotReady   ssoRefusal = "The cluster's sign-in service isn't ready, so the window was not reopened. Try again once it is."
	errReopenBinding    ssoRefusal = "The window could not be reopened, so nothing changed. Try again."
	errReopenFactRecord ssoRefusal = "The window could not be reopened. Try again."
)

// parseSSOReopenSpec decodes an app.sso_reopen_window spec strictly.
func parseSSOReopenSpec(raw json.RawMessage) (*SSOReopenSpec, error) {
	var spec SSOReopenSpec
	if err := decodeStrict(raw, &spec); err != nil {
		return nil, err
	}
	if err := checkSpecAppID(spec.AppID); err != nil {
		return nil, err
	}
	return &spec, nil
}

func ssoReopenSpecAppID(raw json.RawMessage) (string, error) {
	spec, err := parseSSOReopenSpec(raw)
	if err != nil {
		return "", err
	}
	return spec.AppID, nil
}

// ReopenWindowWorkflow is app.sso_reopen_window: reopen, then sso_client.
func (s *SSOClients) ReopenWindowWorkflow() jobs.Workflow {
	return jobs.Workflow{Kind: SSOReopenWindowKind, Steps: []jobs.WorkflowStep{
		{Name: "reopen", Timeout: ssoStepTimeout, Do: s.reopenStep},
		s.ssoClientStep(ssoReopenSpecAppID),
	}}
}

// reopenStep writes app's client bound administrators-first, then clears its
// first-sign-in fact. An already-open window still has its client written.
func (s *SSOClients) reopenStep(sc *jobs.StepCtx) (json.RawMessage, error) {
	id, err := ssoReopenSpecAppID(sc.Spec)
	if err != nil {
		return nil, err
	}
	app, err := s.d.Store.Get(sc.Ctx, id)
	switch {
	case err != nil:
		return nil, errReadApp
	case app == nil:
		return nil, fmt.Errorf("app %q not found", id)
	case app.SSO == nil:
		return nil, errReopenNoSSO
	case !app.SSO.FirstUserIsAdmin:
		return nil, errReopenNotFirst
	case !signInOn(app):
		return nil, errReopenOff
	case s.d.Clients == nil:
		return nil, errReopenNotReady
	}
	ctx := jobs.ContextWithJobID(sc.Ctx, sc.JobID)
	if s.deferred(ctx) != "" {
		return nil, errReopenNotReady
	}
	ac := s.appClient(app)
	ac.AdminsFirst = true
	if _, err := s.d.Clients.EnsureAppClient(ctx, ac); err != nil {
		jobs.LogStep(s.log, sc, slog.LevelError, "This app's sign-in client could not be bound to administrators first.",
			"event", "apps.sso_reopen_failed", "app_id", app.ID, "client_id", ac.ClientID, "err", err.Error())
		return nil, errReopenBinding
	}
	if _, err := s.d.Store.SetSSOFirstExchange(ctx, app.ID, false); err != nil {
		// The client stays bound administrators-first while the api wants the
		// app-client flow: the converger reads that as drift and puts the
		// app-client binding back on its next run (F-1028-08, the package
		// comment).
		jobs.LogStep(s.log, sc, slog.LevelError, "This app's first sign-in could not be cleared, so its window stays closed.",
			"event", "apps.sso_reopen_failed", "app_id", app.ID, "client_id", ac.ClientID, "err", err.Error())
		return nil, errReopenFactRecord
	}
	return json.Marshal(map[string]string{"appId": app.ID, "adminsFirst": AdminsFirstOpen})
}
