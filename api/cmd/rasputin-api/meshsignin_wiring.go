package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/doors"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/converge"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh"
	"github.com/geekdojo/rasputin-control-plane/api/internal/scheduler"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// Adding a device to the private network by signing in at the home door
// (geekdojo/geekdojo-brain#1035, Identity 8.1): the self-hosted Headscale is
// an OIDC client of the home door, under keycloak with the doors on. Its
// secret comes from the identity service's Admin API, and a converge job,
// submitted on facts, writes it and restarts Headscale once when it started
// before the home door answered, after the door is seen answering.

// meshClient is the realm's client Headscale signs people in through.
const meshClient = "rasputin-mesh"

// meshCallbackPath is the path of Headscale's one redirect URI, under its
// server_url (hscontrol/oidc.go:100 at v0.29.9).
const meshCallbackPath = "/oidc/callback"

// meshSignInStepTimeout bounds mesh.signin_converge's one step: two Admin
// API reads, a file write and at most one restart with its health wait
// (HealthTimeout, 30 s). Far past a normal run, so it only marks the job
// dead.
const meshSignInStepTimeout = 3 * time.Minute

// meshJoinGroups decides who may join the private network by signing in:
// the groups claim values Headscale admits (its allowed_groups). The realm's
// rasputin-mesh client maps rasputin_app_role to that claim, so today these
// are the two app roles. This is the one place the rule is decided; only the
// composition root calls it, once, to build the sign-in config.
func meshJoinGroups() []string {
	return []string{string(accounts.AppUser), string(accounts.AppAdmin)}
}

// meshSignInConfig is the supervisor's sign-in, or nil: under keycloak with
// a cluster id the door table accepted, and otherwise none, so the
// container and its config are as before. host is the console's name.
func meshSignInConfig(mode string, table doors.Table, tableErr error, host string) *mesh.SignInConfig {
	if mode != identityModeKeycloak || tableErr != nil || host == "" {
		return nil
	}
	return &mesh.SignInConfig{
		Issuer:        table.Home.Issuer,
		ClientID:      meshClient,
		Hosts:         []string{host, table.Home.Host},
		AllowedGroups: meshJoinGroups(),
	}
}

// meshCallbackURL is Headscale's redirect URI for converge to write, "" when
// there is no self-hosted Headscale signing people in: then the client has
// no redirect URI, which is the closed state.
func meshCallbackURL(sup *mesh.DockerSupervisor, signIn *mesh.SignInConfig) string {
	if sup == nil || signIn == nil {
		return ""
	}
	return sup.ServerURL() + meshCallbackPath
}

// meshClientSecret reads the rasputin-mesh client's secret through the api's
// Admin API session. The value goes from the answer's bytes into a
// secret.Value; no error carries it.
type meshClientSecret struct{ session adminSession }

func (m meshClientSecret) MeshClientSecret(ctx context.Context) (secret.Value, error) {
	var clients []struct {
		ID string `json:"id"`
	}
	if _, err := m.session.Admin(ctx, http.MethodGet, "/admin/realms/"+identityRealm+"/clients?clientId="+meshClient, nil, &clients); err != nil {
		return secret.Value{}, fmt.Errorf("mesh sign-in: find the %s client: %w", meshClient, err)
	}
	if len(clients) != 1 || clients[0].ID == "" {
		return secret.Value{}, fmt.Errorf("mesh sign-in: %d %s clients: %w", len(clients), meshClient, mesh.ErrSignInClientMissing)
	}
	var rep struct {
		Value secretJSON `json:"value"`
	}
	if _, err := m.session.Admin(ctx, http.MethodGet, "/admin/realms/"+identityRealm+"/clients/"+url.PathEscape(clients[0].ID)+"/client-secret", nil, &rep); err != nil {
		rep.Value.v.Destroy()
		return secret.Value{}, fmt.Errorf("mesh sign-in: read the %s client's secret: %w", meshClient, err)
	}
	if rep.Value.v.Len() == 0 {
		return secret.Value{}, fmt.Errorf("mesh sign-in: %w", mesh.ErrSignInSecretEmpty)
	}
	return rep.Value.v, nil
}

// secretJSON decodes a JSON string straight into a secret.Value, with no
// Go string in between. Keycloak's generated client secrets are plain
// alphanumerics, so a string carrying an escape is refused rather than
// decoded.
type secretJSON struct{ v secret.Value }

func (s *secretJSON) UnmarshalJSON(b []byte) error {
	if bytes.Equal(b, []byte("null")) {
		return nil
	}
	if len(b) < 2 || b[0] != '"' || b[len(b)-1] != '"' {
		return errors.New("the client secret is not a JSON string")
	}
	inner := b[1 : len(b)-1]
	if bytes.IndexByte(inner, '\\') >= 0 {
		return errors.New("the client secret carries an escape")
	}
	s.v = secret.New(inner)
	return nil
}

// meshSignInDeps are what the wiring takes from main.
type meshSignInDeps struct {
	sup     *mesh.DockerSupervisor
	signIn  *mesh.SignInConfig
	session adminSession
	monitor interface {
		Ready(ctx context.Context) error
	}
	ledger *jobs.Store
	now    func() time.Time
	log    *slog.Logger
	// caPEM is the controlplane CA the home door's leaf chains to, and
	// doorAddr the address the door probe dials (doorDialAddr).
	caPEM    []byte
	doorAddr string
}

// readyDoor is the home door probe behind the identity service's readiness:
// while Ready fails the door reads as not answering and is not dialed, so an
// identity outage adds no relayed request, and no door WARN, each check
// (F-1035-20). The door relays to the identity service, so it could not
// answer anyway.
type readyDoor struct {
	ready interface {
		Ready(ctx context.Context) error
	}
	door interface {
		Answers(ctx context.Context) error
	}
}

func (r readyDoor) Answers(ctx context.Context) error {
	if err := r.ready.Ready(ctx); err != nil {
		return fmt.Errorf("the home door was not asked: the identity service is not ready: %w", err)
	}
	return r.door.Answers(ctx)
}

// doorDialAddr is where the door probe dials for the api's https address: a
// wildcard or empty host is the loopback, an explicit host is kept, and ""
// (no https listener) stays "", so the probe dials the issuer's host.
func doorDialAddr(httpsAddr string) string {
	if httpsAddr == "" {
		return ""
	}
	host, port, err := net.SplitHostPort(httpsAddr)
	if err != nil {
		return httpsAddr
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}

// meshSignIn is what meshSignInWiring built: all nil when nothing is.
type meshSignIn struct {
	watch    *mesh.SignInWatch
	workflow *jobs.Workflow
	entry    *scheduler.Entry
}

// meshSignInWiring builds the watch, its trigger, its scheduler entry and
// its workflow, only for a self-hosted Headscale with sign-in set. It does
// no I/O.
func meshSignInWiring(d meshSignInDeps) (meshSignIn, error) {
	if d.sup == nil || d.signIn == nil {
		return meshSignIn{}, nil
	}
	if d.session == nil || d.monitor == nil || d.ledger == nil || d.now == nil || d.log == nil {
		return meshSignIn{}, errors.New("mesh sign-in: a collaborator is nil")
	}
	probe, err := mesh.NewIssuerProbe(d.signIn.Issuer, d.doorAddr, d.caPEM)
	if err != nil {
		return meshSignIn{}, fmt.Errorf("mesh sign-in: %w", err)
	}
	w, err := mesh.NewSignInWatch(mesh.SignInWatchDeps{Coordinator: d.sup, Secrets: meshClientSecret{session: d.session},
		Door: readyDoor{ready: d.monitor, door: probe}, Now: d.now, Log: d.log})
	if err != nil {
		return meshSignIn{}, fmt.Errorf("mesh sign-in: %w", err)
	}
	trig, err := converge.NewTrigger(converge.TriggerDeps{Kind: mesh.SignInKind, Ready: d.monitor, Ledger: d.ledger,
		Cond: w.Cond, CondErrLevel: slog.LevelWarn, Log: d.log})
	if err != nil {
		return meshSignIn{}, fmt.Errorf("mesh sign-in: %w", err)
	}
	wf := w.Workflow(meshSignInStepTimeout)
	return meshSignIn{watch: w, workflow: &wf, entry: &scheduler.Entry{Kind: mesh.SignInKind, Interval: storeAuditCheckEvery,
		Due: func(ctx context.Context) (bool, string) {
			w.Observe(ctx)
			return trig.Due(ctx)
		}}}, nil
}

// alerts is the paused warning's source, or nil when nothing was built.
func (m meshSignIn) alerts() func(ctx context.Context, now time.Time) []proto.Alert {
	if m.watch == nil {
		return nil
	}
	return m.watch.Alerts
}
