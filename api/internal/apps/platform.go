package apps

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

// Platform values (geekdojo/geekdojo-brain#1026, app-sso.md §3).
//
// An app whose row carries an sso block signs people in with the cluster's
// account, and its compose reads seven platform values: the sign-in address
// (the app door's issuer) and its discovery document, the app's client id,
// its own https address, the sign-in switch pair and the cluster's CA. The
// push step builds them here, checks them (proto.AppPlatformEnv.Validate), and
// sends them on docker.deploy_platform, only to an agent at or above that
// verb's floor. The agent checks them again before Compose runs. None of them
// is secret.

// platformNeed is what a sign-in app needs of its agent, in the words of the
// refusal a person reads.
const platformNeed = "an app that signs people in with their Rasputin account"

// PlatformDeps are PlatformValues' collaborators, all from the composition
// root.
type PlatformDeps struct {
	// Issuer is the app door's issuer URL, or "" when the doors are off
	// because no cluster id is set. "" refuses every sign-in app's deploy.
	Issuer string
	// AppHost is an app's private-network (tailnet) name, from its name.
	AppHost func(appName string) string
	// CAPEM is the cluster's controlplane CA certificate.
	CAPEM []byte
}

// PlatformValues builds an app's platform values.
type PlatformValues struct {
	d PlatformDeps
}

// NewPlatformValues refuses a nil AppHost and an empty CAPEM: without either
// no sign-in app could ever be deployed, so the wiring is refused instead.
func NewPlatformValues(d PlatformDeps) (*PlatformValues, error) {
	switch {
	case d.AppHost == nil:
		return nil, errors.New("apps: platform values: an app host builder is required")
	case len(d.CAPEM) == 0:
		return nil, errors.New("apps: platform values: the cluster CA is required")
	}
	return &PlatformValues{d: d}, nil
}

// platformRefusal is a refusal that is already the sentence a person reads.
type platformRefusal string

func (r platformRefusal) Error() string { return string(r) }

// errNoSignInAddress is For's refusal while the doors are off.
const errNoSignInAddress platformRefusal = "This app signs people in with their Rasputin account, but this cluster has no sign-in address because no cluster id is set, so it was not deployed."

// For is app's platform values: nil, nil for an app without an sso block, and
// otherwise the seven values, checked. The app's address is its
// private-network name even when it is exposed on the LAN: sign-in uses that
// address. SSO_ENABLED is true and LOCAL_LOGIN false, except for an app
// whose sign-in is switched off (SSOOff, geekdojo/geekdojo-brain#1027): an
// older install keeps its own login.
func (p *PlatformValues) For(app *App) (proto.AppPlatformEnv, error) {
	if app.SSO == nil {
		return nil, nil
	}
	if p.d.Issuer == "" {
		return nil, errNoSignInAddress
	}
	env := proto.AppPlatformEnv{
		tileschema.PlatformIssuerKey:       p.d.Issuer,
		tileschema.PlatformDiscoveryURLKey: p.d.Issuer + "/.well-known/openid-configuration",
		tileschema.PlatformClientIDKey:     "app-" + app.ID,
		tileschema.PlatformAppURLKey:       "https://" + p.d.AppHost(app.Name),
		tileschema.PlatformSSOEnabledKey:   strconv.FormatBool(!app.SSOOff),
		tileschema.PlatformLocalLoginKey:   strconv.FormatBool(app.SSOOff),
		tileschema.PlatformCAPEMKey:        string(p.d.CAPEM),
	}
	if err := env.Validate(); err != nil {
		return nil, err
	}
	return env, nil
}

// CAFingerprint is the fingerprint of the cluster CA the values carry.
func (p *PlatformValues) CAFingerprint() string { return proto.TrustFingerprint(p.d.CAPEM) }

// Issuer is the app door's issuer the values carry, "" while the doors are
// off: what the app drawer shows a manual app's owner
// (geekdojo/geekdojo-brain#1027).
func (p *PlatformValues) Issuer() string { return p.d.Issuer }

// platformSource is what the push and pull steps need: an app's platform
// values (ARCH-ISP). *PlatformValues satisfies it.
type platformSource interface {
	For(app *App) (proto.AppPlatformEnv, error)
}

// caFingerprinter is what the reconcile needs: the current CA's fingerprint.
// *PlatformValues satisfies it.
type caFingerprinter interface {
	CAFingerprint() string
}

// jobSubmitter submits a job; *jobs.Runner satisfies it.
type jobSubmitter interface {
	Submit(ctx context.Context, kind string, spec any, createdBy string) (*jobs.Job, error)
}

// requirePlatform refuses a nil platform source for the named workflow kind,
// as requireSecretSource refuses a nil secret source. A nil *PlatformValues
// is nil too, though the interface holding it is not.
func requirePlatform(kind string, p platformSource) error {
	if pv, ok := p.(*PlatformValues); p == nil || (ok && pv == nil) {
		return fmt.Errorf("apps: %s workflow: a platform value source is required; without one the push step cannot deploy an app that signs people in", kind)
	}
	return nil
}

// checkPlatform is the one platform check the push and pull steps share: the
// platform values app would be deployed with if its row carried sso, and a
// refusal when they cannot be built or its node's agent is below
// docker.deploy_platform's floor. It returns nil, nil for no sso. The floor is
// above docker.deploy_secrets', so this check also covers a compose with
// secrets.
func checkPlatform(ctx context.Context, inv *inventory.Store, platform platformSource, app *App, sso *tileschema.SSO) (proto.AppPlatformEnv, error) {
	target := *app
	target.SSO = sso
	penv, err := platform.For(&target)
	if err != nil || penv == nil {
		return nil, err
	}
	if err := refuseAgentBelow(ctx, inv, app, proto.AppDeployPlatformVerb, platformNeed); err != nil {
		return nil, err
	}
	return penv, nil
}

// reconcilePlatformCA is the reconcile's platform_ca step: every running
// sign-in app whose last deploy carried a CA other than the current one is
// redeployed through app.deploy, so its container gets the new CA. The
// fingerprint is the fact; the tick only backs it up. A submit that fails is
// logged and counted, and the step still succeeds; a store that cannot be
// listed fails it.
func reconcilePlatformCA(store *Store, platform caFingerprinter, submit jobSubmitter) jobs.DoFn {
	return func(sc *jobs.StepCtx) (json.RawMessage, error) {
		all, err := store.List(sc.Ctx)
		if err != nil {
			return nil, fmt.Errorf("list apps: %w", err)
		}
		current := platform.CAFingerprint()
		var submitted, failed int
		for _, app := range all {
			if app.SSO == nil || app.LastStatus != proto.AppStatusRunning || app.PlatformCAFingerprint == current {
				continue
			}
			job, err := submit.Submit(sc.Ctx, "app.deploy", DeploySpec{AppID: app.ID}, "apps-reconcile")
			if err != nil {
				failed++
				sc.Log("warn", fmt.Sprintf("%s: carries cluster CA %s, current is %s; submit app.deploy: %v",
					app.Name, proto.ShortFingerprint(app.PlatformCAFingerprint), proto.ShortFingerprint(current), err))
				continue
			}
			submitted++
			sc.Log("info", fmt.Sprintf("%s: carries cluster CA %s, current is %s; submitted app.deploy %s",
				app.Name, proto.ShortFingerprint(app.PlatformCAFingerprint), proto.ShortFingerprint(current), job.ID))
		}
		return json.Marshal(map[string]int{"submitted": submitted, "submitFailed": failed})
	}
}
