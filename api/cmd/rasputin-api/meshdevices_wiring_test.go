package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	apipkg "github.com/geekdojo/rasputin-control-plane/api/internal/api"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh"
)

// A person's own private-network devices, wiring half
// (geekdojo/geekdojo-brain#1036).

func testMeshService(t *testing.T) *mesh.Service {
	t.Helper()
	st, err := mesh.OpenStore(t.Context(), filepath.Join(t.TempDir(), "mesh.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	c, err := mesh.NewMockClient(filepath.Join(t.TempDir(), "mock.json"))
	if err != nil {
		t.Fatal(err)
	}
	return mesh.NewService(mesh.Config{}, st, c, mesh.NewNoopSupervisor())
}

type recDevicesHook struct{ subs []string }

func (h *recDevicesHook) Revoke(_ context.Context, sub string, _ accounts.RevokeKind) (accounts.Outcome, error) {
	h.subs = append(h.subs, sub)
	return accounts.Outcome{Outcome: "ended"}, nil
}

// hookOutcomes runs the revocation's three hook steps for w and returns
// their outcomes.
func hookOutcomes(t *testing.T, w accountsWiring) map[string]string {
	t.Helper()
	spec, err := json.Marshal(accounts.Spec{AccountID: "sub-1", Kind: accounts.Disable})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, s := range w.revoker.Workflow().Steps {
		if s.Name != accounts.StepDevices && s.Name != accounts.StepApps && s.Name != accounts.StepNetwork {
			continue
		}
		raw, err := s.Do(&jobs.StepCtx{Ctx: t.Context(), JobID: "j", Spec: spec, Log: func(string, string) {}})
		var o accounts.Outcome
		if err != nil || json.Unmarshal(raw, &o) != nil {
			t.Fatalf("%s: %s, %v", s.Name, raw, err)
		}
		out[s.Name] = o.Outcome
	}
	return out
}

// TC-1036-23: with no devicesHook the devices step is not built, as before;
// with one it runs it, and the app and network steps are unchanged.
func TestWireAccounts_DevicesHook_TC1036_23(t *testing.T) {
	d, _ := accountsFixture(t, filepath.Join(t.TempDir(), "rasputin.db"))
	plain, err := wireAccounts(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	if got := hookOutcomes(t, plain); got[accounts.StepDevices] != "not_built" || got[accounts.StepApps] != "not_built" || got[accounts.StepNetwork] != "not_built" {
		t.Errorf("no devicesHook: %v", got)
	}
	h := &recDevicesHook{}
	d.devicesHook = h
	hooked, err := wireAccounts(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	if got := hookOutcomes(t, hooked); got[accounts.StepDevices] != "ended" || got[accounts.StepApps] != "not_built" || got[accounts.StepNetwork] != "not_built" ||
		len(h.subs) != 1 || h.subs[0] != "sub-1" {
		t.Errorf("with a devicesHook: %v, revoked %v", got, h.subs)
	}
}

// TC-1036-23: the issuer is set only for a self-hosted Headscale that signs
// people in, and main hands the real hook, the issuer and the alert over.
func TestMeshSignInIssuer_TC1036_23(t *testing.T) {
	sup, si := testSignInSupervisor(t)
	if got := meshSignInIssuer(sup, si); got != "https://sso-ci.local/realms/rasputin" || got != si.Issuer {
		t.Errorf("self-hosted: %q", got)
	}
	if got := meshSignInIssuer(nil, si); got != "" {
		t.Errorf("not self-hosted: %q", got)
	}
	if got := meshSignInIssuer(sup, nil); got != "" {
		t.Errorf("no sign-in: %q", got)
	}
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"devicesHook, err := mesh.NewDeviceHook(meshSvc)", "devicesHook: devicesHook",
		"meshSignInIssuer(mw.docker, meshSignInCfg)", "alertsSvc.SetMeshOwedAlerts(meshSvc.OwedExpiryAlerts)", "meshDevs.install(srv)"} {
		if strings.Count(string(src), want) != 1 {
			t.Errorf("main.go holds %q %d times, want once", want, strings.Count(string(src), want))
		}
	}
}

type personDevicesSink struct{ n int }

func (s *personDevicesSink) SetPersonDevices(d apipkg.PersonDevices, r apipkg.DeviceRequester) {
	if d != nil && r != nil {
		s.n++
	}
}

// TC-1036-23: the removal Job registers and the api gets the devices under
// keycloak only, and a missing collaborator is refused.
func TestWireMeshDevices_TC1036_23(t *testing.T) {
	d, _ := accountsFixture(t, filepath.Join(t.TempDir(), "rasputin.db"))
	acct, err := wireAccounts(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	r, sink := &registered{kinds: map[string]jobs.Workflow{}}, &personDevicesSink{}
	full := meshDevicesDeps{devices: testMeshService(t), requests: acct.requests, runner: r, changed: func(string) {}, log: slog.New(slog.DiscardHandler)}

	off := full
	off.requests = nil
	w, err := wireMeshDevices(off)
	w.install(sink)
	if err != nil || len(r.kinds) != 0 || sink.n != 0 {
		t.Errorf("outside keycloak: %v, %v, installed %d", err, r.kinds, sink.n)
	}
	for name, edit := range map[string]func(*meshDevicesDeps){
		"devices": func(d *meshDevicesDeps) { d.devices = nil }, "runner": func(d *meshDevicesDeps) { d.runner = nil },
		"changed": func(d *meshDevicesDeps) { d.changed = nil }, "log": func(d *meshDevicesDeps) { d.log = nil },
	} {
		bad := full
		edit(&bad)
		if _, err := wireMeshDevices(bad); err == nil {
			t.Errorf("no %s was accepted", name)
		}
	}
	w, err = wireMeshDevices(full)
	if err != nil {
		t.Fatal(err)
	}
	w.install(sink)
	if wf, ok := r.kinds[accounts.KindRemoveMeshDevice]; !ok || wf.System || len(wf.Steps) != 1 || sink.n != 1 {
		t.Errorf("registered %v, installed %d", r.kinds, sink.n)
	}
}
