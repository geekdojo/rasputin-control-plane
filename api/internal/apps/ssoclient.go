package apps

// The sign-in client as a job step (geekdojo/geekdojo-brain#1027, Identity
// 7.3; app-sso.md §4).
//
// An app whose tile signs people in with the cluster's account gets a client
// in the identity service before its compose is pushed (sso_client), and the
// client is removed before its row is (teardown_sso_client). The client's
// secret exists only in the secret store, through the same chain push
// resolves ${secret:oidc-client-secret} with, and in the identity service's
// tmpfs vault file, written by Materialize.
//
// The client record (App.SSOClient) is the only trigger for an identity
// call (F-1027-15): "" means no client was ever written, so the app never
// depends on the identity service, whatever its sso columns hold. pending is
// written before the first write to the identity service and removing before
// the delete, so a record that is not "" always means a client may exist.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/api/door/policy"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/converge"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

// The two non-hash values of the client record.
const (
	SSOClientPending  = "pending"
	SSOClientRemoving = "removing"
)

// SSOConvergeKind is the sweep's job kind: a system job, submitted by its
// trigger on facts.
const SSOConvergeKind = "apps.sso_converge"

// ssoStepTimeout bounds one sso_client or teardown step: a few Admin API
// calls and one store read. It only marks a step gone far outside normal as
// dead.
const ssoStepTimeout = 2 * time.Minute

// AppClientManager writes and removes app clients in the identity service
// (*converge.Converger).
type AppClientManager interface {
	EnsureAppClient(ctx context.Context, a flows.AppClient) (converge.AppClientOutcome, error)
	RemoveAppClient(ctx context.Context, clientID string) error
	// Generation counts the realm readings that found a difference.
	Generation() uint64
}

// ssoVault is the identity service's vault entries (*vault.Vault).
type ssoVault interface {
	Put(appID string, value secret.Value) error
	Remove(appID string) error
	Materialized(appID string) bool
}

// identityReady is the identity service's readiness (identitystate.Monitor).
type identityReady interface {
	Ready(ctx context.Context) error
}

// migrationLag is the realm migrations' record (migrations.Runner).
type migrationLag interface {
	Lagging(ctx context.Context) (applied, want int, err error)
}

// ssoStore is the apps ledger as SSOClients reads and writes it (*Store).
type ssoStore interface {
	Get(ctx context.Context, id string) (*App, error)
	List(ctx context.Context) ([]*App, error)
	SetSSOClient(ctx context.Context, id, record string) error
	SetSSOFirstExchange(ctx context.Context, id string, seen bool) (changed bool, err error)
}

// GroupAppRows is the groups' side of an app's client
// (geekdojo/geekdojo-brain#1205), the composition root's adapter over the
// accounts' record and sync: RemoveClient removes the client's rows from the
// api's record of the apps each group lists (*accounts.GroupApps), when the
// app is deleted; GroupsClientCreated hears that a groups-shaped app's client
// was created in the identity service, its record now a hash, which makes
// the sync of what each group's apps receive due, so the members of a group
// that lists the app get its group names at once (F-1205-01).
type GroupAppRows interface {
	RemoveClient(ctx context.Context, clientID string) error
	GroupsClientCreated(ctx context.Context, clientID string)
}

// SSODeps are SSOClients' collaborators. NewSSOClients refuses a nil one.
type SSODeps struct {
	Store ssoStore
	Vault ssoVault
	// Secrets is the deploy family's secret source: the chain push resolves
	// ${secret:} through.
	Secrets SecretSource
	// StoreState is the secret store's state (the readiness monitor), which
	// SweepKey folds in so the store coming back re-arms the sweep
	// (F-1027-20).
	StoreState SecretStoreState
	// RouteHosts are an app's route hosts (mesh.AppRouteHosts): the tailnet
	// name, and the LAN name while the app is exposed there.
	RouteHosts func(appName string, exposeLAN bool) []string
	// Clients is the identity service's client writer, nil outside
	// keycloak; Ready and Migrated are its readiness and its migrations'
	// record, required with it. GroupApps is required with it too: no group
	// can list an app outside keycloak, so with Clients nil it may be nil
	// (geekdojo/geekdojo-brain#1205).
	Clients   AppClientManager
	Ready     identityReady
	Migrated  migrationLag
	GroupApps GroupAppRows
	// BackchannelBase is the api's relay route an app client's back-channel
	// URL is this plus its client id, for an app whose tile declares
	// back-channel logout (geekdojo/geekdojo-brain#1029).
	BackchannelBase string
	Log             *slog.Logger
}

// SSOClients is the sign-in client's service: the job steps, the sweep, the
// door's lookup, the converger's bindings and the identity state's
// apps-paused fact.
type SSOClients struct {
	d   SSODeps
	log *slog.Logger
}

// NewSSOClients checks d and returns the service. It does no I/O.
func NewSSOClients(d SSODeps) (*SSOClients, error) {
	switch {
	case d.Store == nil || d.Vault == nil || d.Secrets == nil || d.StoreState == nil || d.RouteHosts == nil || d.Log == nil:
		return nil, errors.New("apps: NewSSOClients: a collaborator is nil")
	case d.Clients != nil && (d.Ready == nil || d.Migrated == nil):
		return nil, errors.New("apps: NewSSOClients: Clients needs Ready and Migrated")
	case d.Clients != nil && d.GroupApps == nil:
		return nil, errors.New("apps: NewSSOClients: Clients needs GroupApps")
	}
	return &SSOClients{d: d, log: d.Log.With("component", "apps")}, nil
}

// ssoRefusal is a refusal that is already the sentence a person reads.
type ssoRefusal string

func (r ssoRefusal) Error() string { return string(r) }

const (
	errIdentityOff   ssoRefusal = "This app signs people in with their Rasputin account, but this cluster's sign-in service is not running, so it was not deployed."
	errOwnerSecret   ssoRefusal = "Set this app's sign-in secret in its secrets, then deploy it again."
	errNoSecret      ssoRefusal = "This app's sign-in secret could not be read, so it was not deployed."
	errTeardownReady ssoRefusal = "This app's sign-in settings can't be removed because the cluster's sign-in service isn't ready. Try again once it is."
	errEnsure        ssoRefusal = "This app's sign-in settings could not be written to the cluster's sign-in service, so it was not deployed."
	errRemove        ssoRefusal = "This app's sign-in settings could not be removed from the cluster's sign-in service, so it was not deleted. Try again."
	errRecord        ssoRefusal = "This app's sign-in record could not be saved, so the job stopped. Try again."
	errVaultWrite    ssoRefusal = "This app's sign-in secret could not be handed to the cluster's sign-in service, so it was not deployed."
	errVaultRemove   ssoRefusal = "This app's sign-in secret could not be removed from the cluster's sign-in service, so it was not deleted. Try again."
	errReadApp       ssoRefusal = "This app's record could not be read, so its sign-in settings were not changed."
	errGroupApps     ssoRefusal = "This app's group choices could not be removed, so it was not deleted. Try again."
)

// clientHash reports whether a client record is a hash: a client the
// identity service holds as it was written.
func clientHash(record string) bool {
	if len(record) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(record)
	return err == nil
}

// signInOn is an app that signs people in with the cluster's account.
func signInOn(app *App) bool { return app.SSO != nil && !app.SSOOff }

// vaultBacked is an app whose client reads its secret from the vault.
func vaultBacked(app *App) bool { return app.SSO != nil && app.SSO.VaultBackedClient() }

// adminsFirst is an app whose administrators-first window is open: its tile
// makes its first user its administrator and the app door has not seen its
// client's first successful code exchange (geekdojo/geekdojo-brain#1028).
func adminsFirst(app *App) bool {
	return app.SSO != nil && app.SSO.FirstUserIsAdmin && !app.SSOFirstExchange
}

// appClient is what the api knows about app's client.
func (s *SSOClients) appClient(app *App) flows.AppClient {
	sso := app.SSO
	a := flows.AppClient{ClientID: flows.AppClientID(app.ID), AppID: app.ID, PKCE: sso.PKCE,
		NativeRedirects: sso.NativeRedirects, Scopes: sso.Scopes, AccessTokenSeconds: sso.MinAccessTokenSeconds,
		AdminsFirst: adminsFirst(app), GroupsShape: sso.GroupsShape()}
	switch {
	case sso.PublicClient():
		a.Kind = flows.KindPublic
	case sso.OwnerSecretClient():
		a.Kind = flows.KindOwnerSecret
	default:
		a.Kind = flows.KindConfidential
	}
	if sso.Role != nil {
		a.RoleClaim, a.RoleShape = sso.Role.Claim, sso.Role.Shape
	}
	if sso.Logout != nil {
		a.BackchannelURL = s.d.BackchannelBase + flows.AppClientID(app.ID)
	}
	for _, host := range s.d.RouteHosts(app.Name, app.ExposeLAN) {
		if host == "" {
			continue
		}
		for _, p := range sso.RedirectPaths {
			a.RedirectURIs = append(a.RedirectURIs, "https://"+host+p)
		}
		for _, p := range sso.PostLogoutPaths {
			a.PostLogoutURIs = append(a.PostLogoutURIs, "https://"+host+p)
		}
	}
	return a
}

// desiredHash is the hash app's client is written with.
func (s *SSOClients) desiredHash(app *App) string {
	return flows.RenderAppClient(s.appClient(app)).Hash()
}

// attrs are a record's fields.
func ssoAttrs(event string, app *App, jobID string) []slog.Attr {
	return []slog.Attr{slog.String("event", event), slog.String("app_id", app.ID),
		slog.String("client_id", flows.AppClientID(app.ID)), slog.String("job_id", jobID)}
}

// Materialize resolves appID's client secret through the deploy family's
// chain and writes it into the identity service's vault. A public client,
// and an app with no sso block, have nothing to write.
func (s *SSOClients) Materialize(ctx context.Context, appID string) error {
	app, err := s.d.Store.Get(ctx, appID)
	if err != nil {
		return fmt.Errorf("apps: materialize %s: %w", appID, err)
	}
	if app == nil {
		return fmt.Errorf("%w: %s", ErrAppNotFound, appID)
	}
	return s.materialize(ctx, app)
}

func (s *SSOClients) materialize(ctx context.Context, app *App) error {
	if !vaultBacked(app) {
		return nil
	}
	compose, env, err := s.d.Secrets.ResolveCompose(ctx, app.ID, tileschema.SecretTokenPrefix+tileschema.SSOClientSecretName+"}")
	if err != nil {
		return resolveError(app.ID, err)
	}
	compose.Destroy()
	defer func() {
		for _, v := range env {
			v.Destroy()
		}
	}()
	value, ok := env[proto.SecretEnvName(tileschema.SSOClientSecretName)]
	switch {
	case (!ok || value.Len() == 0) && app.SSO.OwnerSecretClient():
		return errOwnerSecret
	case !ok || value.Len() == 0:
		return errNoSecret
	}
	if err := s.d.Vault.Put(app.ID, value); err != nil {
		return errVaultWrite
	}
	return nil
}

// MaterializeAll writes the vault entry of every app whose record is a hash
// and whose client is vault-backed: on the store's first ready reading, so a
// client is never paused longer than the store is (F-1027-03). A per-app
// failure is logged and the others still run.
func (s *SSOClients) MaterializeAll(ctx context.Context) {
	all, err := s.d.Store.List(ctx)
	if err != nil {
		s.log.LogAttrs(ctx, slog.LevelWarn, "The apps could not be listed, so no sign-in secret was handed to the sign-in service.",
			slog.String("event", "apps.vault_materialize_failed"), slog.String("err", err.Error()))
		return
	}
	for _, app := range all {
		if !clientHash(app.SSOClient) || !vaultBacked(app) {
			continue
		}
		if err := s.materialize(ctx, app); err != nil {
			s.log.LogAttrs(ctx, slog.LevelWarn, "An app's sign-in secret could not be handed to the sign-in service; its sign-in stays paused.",
				slog.String("event", "apps.vault_materialize_failed"), slog.String("app_id", app.ID), slog.String("code", refusalCode(err)))
		}
	}
}

// refusalCode is a refusal's stable code: a coded refusal's own, else
// "sso_client".
func refusalCode(err error) string {
	var coded codedRefusal
	if errors.As(err, &coded) {
		return coded.Code()
	}
	var r ssoRefusal
	if errors.As(err, &r) {
		switch r {
		case errOwnerSecret:
			return "owner_secret_unset"
		case errVaultWrite:
			return "vault_write_failed"
		}
	}
	return "sso_client"
}

// converge is sso_client's body for one app.
func (s *SSOClients) converge(ctx context.Context, app *App, jobID string) error {
	switch {
	case !signInOn(app) && app.SSOClient == "":
		// No client was ever written: nothing but a local file this
		// process may have written depends on the identity service.
		if err := s.d.Vault.Remove(app.ID); err != nil {
			return errVaultRemove
		}
		return nil
	case !signInOn(app), app.SSOClient == SSOClientRemoving:
		// F-1027-18: a removing record always continues the teardown.
		return s.teardown(ctx, app, jobID)
	}
	if s.d.Clients == nil {
		return errIdentityOff
	}
	if err := s.materialize(ctx, app); err != nil {
		return err
	}
	if reason := s.deferred(ctx); reason != "" {
		s.log.LogAttrs(ctx, slog.LevelWarn, "This app's sign-in client was not written because "+reason+"; it is written once the service is ready.",
			ssoAttrs("apps.sso_client_deferred", app, jobID)...)
		return nil
	}
	if app.SSOClient == "" {
		if err := s.record(ctx, app, SSOClientPending, jobID); err != nil {
			return err
		}
	}
	ac := s.appClient(app)
	out, err := s.d.Clients.EnsureAppClient(ctx, ac)
	if err != nil {
		s.log.LogAttrs(ctx, slog.LevelError, "This app's sign-in client could not be written.",
			append(ssoAttrs("apps.sso_client_failed", app, jobID), slog.String("err", err.Error()))...)
		return errEnsure
	}
	if err := s.record(ctx, app, flows.RenderAppClient(ac).Hash(), jobID); err != nil {
		return err
	}
	// F-1205-01: a groups-shaped client created (or created again, after
	// sign-in was switched off and on) is listed from now on, its record a
	// hash, so the members of each group that lists it are owed its group
	// names. Told after the record, so the sync it makes due reads the app.
	if out.Created && ac.GroupsShape {
		s.d.GroupApps.GroupsClientCreated(ctx, ac.ClientID)
	}
	return nil
}

// deferred is why the identity service cannot take a write now, "" when it
// can.
func (s *SSOClients) deferred(ctx context.Context) string {
	if err := s.d.Ready.Ready(ctx); err != nil {
		return "the cluster's sign-in service is not ready"
	}
	applied, want, err := s.d.Migrated.Lagging(ctx)
	if err != nil || applied < want {
		return "the cluster's sign-in service has not finished updating"
	}
	return ""
}

// record writes app's client record.
func (s *SSOClients) record(ctx context.Context, app *App, record, jobID string) error {
	if err := s.d.Store.SetSSOClient(ctx, app.ID, record); err != nil {
		s.log.LogAttrs(ctx, slog.LevelError, "This app's sign-in client record could not be written.",
			append(ssoAttrs("apps.sso_client_failed", app, jobID), slog.String("err", err.Error()))...)
		return errRecord
	}
	app.SSOClient = record
	return nil
}

// teardown removes app's client and its vault entry, keyed on the derived
// client id. It runs only for a record that is not "": removing first, so
// the door refuses the client and the bindings drop it, then the client,
// then the file, then "". A retry finds removing and finishes (F-1027-07).
func (s *SSOClients) teardown(ctx context.Context, app *App, jobID string) error {
	if s.d.Clients == nil || s.d.Ready.Ready(ctx) != nil {
		return errTeardownReady
	}
	if app.SSOClient != SSOClientRemoving {
		if err := s.record(ctx, app, SSOClientRemoving, jobID); err != nil {
			return err
		}
	}
	if err := s.d.Clients.RemoveAppClient(ctx, flows.AppClientID(app.ID)); err != nil {
		s.log.LogAttrs(ctx, slog.LevelError, "This app's sign-in client could not be removed.",
			append(ssoAttrs("apps.sso_client_failed", app, jobID), slog.String("err", err.Error()))...)
		return errRemove
	}
	if err := s.d.Vault.Remove(app.ID); err != nil {
		return errVaultRemove
	}
	return s.record(ctx, app, "", jobID)
}

// ssoClientStep is the sso_client step for a saga whose spec is in appID's
// shape: it runs before push, so an app is never pushed with a client that
// was not written.
func (s *SSOClients) ssoClientStep(appID specAppID) jobs.WorkflowStep {
	return jobs.WorkflowStep{Name: "sso_client", Timeout: ssoStepTimeout, Do: func(sc *jobs.StepCtx) (json.RawMessage, error) {
		id, err := appID(sc.Spec)
		if err != nil {
			return nil, err
		}
		app, err := s.d.Store.Get(sc.Ctx, id)
		if err != nil {
			return nil, errReadApp
		}
		if app == nil {
			return nil, fmt.Errorf("app %q not found", id)
		}
		if err := s.converge(jobs.ContextWithJobID(sc.Ctx, sc.JobID), app, sc.JobID); err != nil {
			return nil, err
		}
		return json.Marshal(map[string]string{"appId": app.ID, "client": clientState(app.SSOClient)})
	}}
}

// clientState is a record as a step result names it: never the hash.
func clientState(record string) string {
	switch {
	case record == "":
		return "none"
	case clientHash(record):
		return "written"
	}
	return record
}

// teardownStep is app.delete's teardown_sso_client: an app with a record
// that is not "" has its client and vault entry removed; one with "" only
// has a local vault file removed, and calls nothing else.
func (s *SSOClients) teardownStep() jobs.WorkflowStep {
	return jobs.WorkflowStep{Name: "teardown_sso_client", Timeout: ssoStepTimeout, Do: func(sc *jobs.StepCtx) (json.RawMessage, error) {
		spec, err := parseDeleteSpec(sc.Spec)
		if err != nil {
			return nil, err
		}
		app, err := s.d.Store.Get(sc.Ctx, spec.AppID)
		if err != nil {
			return nil, errReadApp
		}
		if app == nil {
			return json.Marshal(map[string]string{"appId": spec.AppID, "client": "already-gone"})
		}
		ctx := jobs.ContextWithJobID(sc.Ctx, sc.JobID)
		state := "none"
		if app.SSOClient == "" {
			if err := s.d.Vault.Remove(app.ID); err != nil {
				return nil, errVaultRemove
			}
		} else {
			if err := s.teardown(ctx, app, sc.JobID); err != nil {
				return nil, err
			}
			state = "removed"
		}
		if err := s.removeGroupApps(ctx, app, sc.JobID); err != nil {
			return nil, err
		}
		return json.Marshal(map[string]string{"appId": app.ID, "client": state})
	}}
}

// removeGroupApps removes the rows of app's client from every group's apps,
// once its client is gone and before its row is: a deleted app is listed by
// no group (geekdojo/geekdojo-brain#1205). Switching sign-in off never calls
// it, so the administrator's choices survive that. With GroupApps nil
// (outside keycloak, where no row can exist) it does nothing. A failed
// delete stops the app delete, and a retry finds the client gone and deletes
// the rows again, which is idempotent.
func (s *SSOClients) removeGroupApps(ctx context.Context, app *App, jobID string) error {
	if s.d.GroupApps == nil {
		return nil
	}
	if err := s.d.GroupApps.RemoveClient(ctx, flows.AppClientID(app.ID)); err != nil {
		s.log.LogAttrs(ctx, slog.LevelError, "This app's group choices could not be removed.",
			append(ssoAttrs("apps.group_apps_remove_failed", app, jobID), slog.String("err", err.Error()))...)
		return errGroupApps
	}
	return nil
}

// sweepWanted is an app the sweep converges: one that signs in, or one whose
// record is not "".
func sweepWanted(app *App) bool { return signInOn(app) || app.SSOClient != "" }

// SSOConvergeWorkflow is apps.sso_converge: converge every app that signs in
// or holds a record. A per-app failure is logged and counted; the step
// succeeds. It is a system job.
func (s *SSOClients) SSOConvergeWorkflow() jobs.Workflow {
	return jobs.Workflow{Kind: SSOConvergeKind, System: true, Steps: []jobs.WorkflowStep{{
		Name: "converge", Timeout: ssoStepTimeout,
		Do: func(sc *jobs.StepCtx) (json.RawMessage, error) {
			all, err := s.d.Store.List(sc.Ctx)
			if err != nil {
				return nil, fmt.Errorf("list apps: %w", err)
			}
			ctx := jobs.ContextWithJobID(sc.Ctx, sc.JobID)
			ok, failed := 0, 0
			for _, app := range all {
				if !sweepWanted(app) {
					continue
				}
				if err := s.converge(ctx, app, sc.JobID); err != nil {
					failed++
					s.log.LogAttrs(ctx, slog.LevelWarn, "An app's sign-in client could not be brought up to date; the others were.",
						append(ssoAttrs("apps.sso_converge_failed", app, sc.JobID), slog.String("err", err.Error()))...)
					continue
				}
				ok++
			}
			return json.Marshal(map[string]int{"ok": ok, "failed": failed})
		},
	}}}
}

// SweepCond is the sweep trigger's condition: due once the realm's
// migrations are applied, re-armed by SweepKey.
func (s *SSOClients) SweepCond(ctx context.Context) (due bool, reason, rearm string, err error) {
	if s.d.Migrated == nil {
		return false, "", "", nil
	}
	applied, want, err := s.d.Migrated.Lagging(ctx)
	if err != nil {
		return false, "", "", err
	}
	if applied < want {
		return false, "", "", nil
	}
	key, err := s.SweepKey(ctx)
	if err != nil {
		return false, "", "", err
	}
	return true, "The apps' sign-in clients are brought up to date.", key, nil
}

// SweepKey changes whenever a sweep could change something: an app's
// desired client (its sso block, name, exposure, switch) or record, which
// clients this process has materialized, the secret store's state, and the
// converger's generation. A store read that fails is returned, which the
// trigger logs; it fails only when ctx ended.
func (s *SSOClients) SweepKey(ctx context.Context) (string, error) {
	all, err := s.d.Store.List(ctx)
	if err != nil {
		return "", err
	}
	store := "none"
	if s.d.StoreState.Configured() {
		st, err := s.d.StoreState.State(ctx)
		if err != nil {
			return "", err
		}
		store = string(st)
	}
	h := sha256.New()
	fmt.Fprintf(h, "store|%s\n", store)
	for _, app := range all {
		if !sweepWanted(app) {
			continue
		}
		desired := ""
		if app.SSO != nil {
			desired = s.desiredHash(app)
		}
		fmt.Fprintf(h, "%s|%s|%s|%t|%t\n", app.ID, desired, app.SSOClient, app.SSOOff, s.d.Vault.Materialized(app.ID))
	}
	if c := s.d.Clients; c != nil {
		fmt.Fprintf(h, "gen|%d\n", c.Generation())
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// AppClient is the door's lookup of an app client (policy.AppClients): only
// an app-<ULID> whose record is a hash, with its tile's FormPost, and
// SecretPaused while a vault-backed client's entry is not written by this
// process. A read error is returned, which the door refuses.
func (s *SSOClients) AppClient(ctx context.Context, clientID string) (policy.AppClient, bool, error) {
	appID, ok := flows.AppIDOf(clientID)
	if !ok || !proto.ValidAppID(appID) {
		return policy.AppClient{}, false, nil
	}
	app, err := s.d.Store.Get(ctx, appID)
	if err != nil {
		return policy.AppClient{}, false, fmt.Errorf("apps: look up client %s: %w", clientID, err)
	}
	if app == nil || app.SSO == nil || !clientHash(app.SSOClient) {
		return policy.AppClient{}, false, nil
	}
	return policy.AppClient{FormPost: app.SSO.FormPost, SecretPaused: vaultBacked(app) && !s.d.Vault.Materialized(app.ID)}, true, nil
}

// Bindings are the app clients' sign-in variants for converge: every app
// whose record is a hash, bound as its client renders (binding). A read
// error is returned, which converge reads as no new state.
func (s *SSOClients) Bindings(ctx context.Context) (map[string]flows.Variant, error) {
	all, err := s.d.Store.List(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]flows.Variant{}
	for _, app := range all {
		if clientHash(app.SSOClient) {
			out[flows.AppClientID(app.ID)] = s.binding(app)
		}
	}
	return out, nil
}

// binding is app's client's browser flow: the one its render names, so the
// binding has one source (F-1028-01). An app whose sso block is gone beside
// a hash record (a revert or upgrade that dropped it while the identity
// service was down, teardown pending) gets the gated app-client flow and is
// never dereferenced.
func (s *SSOClients) binding(app *App) flows.Variant {
	if app.SSO == nil {
		return flows.AppClients
	}
	return flows.RenderAppClient(s.appClient(app)).Binding
}

// FirstExchange records that the app door saw clientID's first successful
// code exchange (policy.Exchanges), for every app client whether or not its
// tile makes its first user its administrator. The recording is what closes
// an open window: the sweep's key and the converger's bindings both read it.
// A client id that is not an app's, and an unknown app, record nothing and
// return nil; a store error is returned. admins_first in the INFO record is
// whether this recording closed an open window.
func (s *SSOClients) FirstExchange(ctx context.Context, clientID string) error {
	appID, ok := flows.AppIDOf(clientID)
	if !ok || !proto.ValidAppID(appID) {
		return nil
	}
	app, err := s.d.Store.Get(ctx, appID)
	if err != nil {
		return fmt.Errorf("apps: read the app of %s to record its first sign-in: %w", clientID, err)
	}
	if app == nil {
		return nil
	}
	changed, err := s.d.Store.SetSSOFirstExchange(ctx, appID, true)
	if err != nil {
		return fmt.Errorf("apps: record the first sign-in of %s: %w", clientID, err)
	}
	if changed {
		s.log.LogAttrs(ctx, slog.LevelInfo, "An app's first sign-in was recorded.",
			slog.String("event", "apps.sso_first_exchange"), slog.String("app_id", appID), slog.String("client_id", clientID),
			slog.Bool("admins_first", adminsFirst(app)))
	}
	return nil
}

// PausedFact is the identity state's apps-paused fact: some app whose record
// is a hash has a vault-backed client this process has not materialized. A
// read error is returned, which the identity state reads as paused.
func (s *SSOClients) PausedFact(ctx context.Context) (bool, error) {
	all, err := s.d.Store.List(ctx)
	if err != nil {
		return true, err
	}
	for _, app := range all {
		if clientHash(app.SSOClient) && vaultBacked(app) && !s.d.Vault.Materialized(app.ID) {
			return true, nil
		}
	}
	return false, nil
}

// ShapedApp is one app whose client the identity service holds and whose
// tile declares its claim shape: its client id, its name and the declared
// shape (tileschema.SSOClaimShapeGroups or SSOClaimShapeRole).
type ShapedApp struct {
	ClientID, Name, Shape string
}

// ShapedApps lists every app whose record is a hash (its client exists in the
// identity service) and whose sso block declares a claim shape: the catalog
// apps a group can be offered (geekdojo/geekdojo-brain#1205). An app that
// declares no shape, a stored block from before the field, is left off,
// never guessed. A store read that fails is returned, which fails the whole
// group-app read (ERR-CLOSED).
func (s *SSOClients) ShapedApps(ctx context.Context) ([]ShapedApp, error) {
	all, err := s.d.Store.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("apps: list the apps a group can choose: %w", err)
	}
	var out []ShapedApp
	for _, app := range all {
		if app.SSO == nil || app.SSO.ClaimShape == "" || !clientHash(app.SSOClient) {
			continue
		}
		out = append(out, ShapedApp{ClientID: flows.AppClientID(app.ID), Name: app.Name, Shape: app.SSO.ClaimShape})
	}
	return out, nil
}

// requireSSO refuses a nil SSOClients for the named workflow kind: without
// it a sign-in app would be pushed with no client, or deleted leaving one.
func requireSSO(kind string, s *SSOClients) error {
	if s == nil {
		return errors.New("apps: " + kind + " workflow: the sign-in client service is required; without it an app that signs people in would be deployed or deleted without its client")
	}
	return nil
}
