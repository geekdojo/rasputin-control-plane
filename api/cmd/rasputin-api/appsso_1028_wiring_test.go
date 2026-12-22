package main

import (
	"errors"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// TC-1028-11: the door policy's Exchanges is the same sign-in client service
// its AppClients is, and app.sso_reopen_window is registered, so jobs.Submit
// accepts it rather than refusing it as unknown, under keycloak and with the
// identity service off.
func TestAppSSO_ReopenAndExchangesWiring_TC1028_11(t *testing.T) {
	w := mainSSO(t, identityModeKeycloak, nil)
	deps := doorPolicyDeps(doorMountDeps{appClients: w.clients, exchanges: w.clients})
	if deps.Exchanges != any(w.clients) || deps.AppClients != any(w.clients) {
		t.Errorf("Exchanges %T, AppClients %T: want the one SSOClients", deps.Exchanges, deps.AppClients)
	}
	for _, mode := range []string{identityModeKeycloak, identityModeOff} {
		r := jobs.NewRunner(openJobStore(t), nil)
		if _, err := r.Submit(t.Context(), apps.SSOReopenWindowKind, apps.SSOReopenSpec{AppID: ssoAppID}, "system"); !errors.Is(err, jobs.ErrUnknownKind) {
			t.Fatalf("%s: before register, Submit = %v, want unknown job kind", mode, err)
		}
		mainSSO(t, mode, nil).register(r)
		j, err := r.Submit(t.Context(), apps.SSOReopenWindowKind, apps.SSOReopenSpec{AppID: ssoAppID}, "system")
		r.Wait()
		if err != nil || j == nil {
			t.Errorf("%s: Submit = %v %v, want the job accepted", mode, j, err)
		}
	}
}
