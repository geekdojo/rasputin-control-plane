package apps

// The app drawer's sign-in switch (geekdojo/geekdojo-brain#1027, Identity
// 7.3 part B; app-sso.md §4, accounts-and-sign-in.md §5.6 "First release").
//
// app.sso turns an installed app's sign-in with the cluster's account on or
// off. Off keeps the app's own login (sso_off, which an upgrade sets for an
// older install). Turning it on where the app may already hold local
// accounts needs the owner's acknowledgement: the request carries the state
// token the 409 handed out, and the switch step checks it again against the
// row as it is when the job runs, so neither a stale token nor a job
// submitted through POST /api/jobs without one can switch it on. The rest of
// the saga is the deploy family's: sso_client writes or removes the client,
// push redeploys the app with the switched platform values, leaf re-delivers
// its proxy leaf.

import (
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/nats-io/nats.go"
)

// SSOSwitchKind is the switch's job kind, appTier like the other app sagas.
const SSOSwitchKind = "app.sso"

// SSOSwitchConfirmSentence is what turning sign-in on asks the owner to
// acknowledge (accounts-and-sign-in.md, "First release").
const SSOSwitchConfirmSentence = "People whose Rasputin sign-in name or email matches an account already in this app will sign in as that account. Check that app's accounts first."

// SSOSwitchSpec is the spec of an app.sso job. On is required; StateToken
// is the token the confirmation handed out, needed to turn sign-in on.
type SSOSwitchSpec struct {
	AppID      string `json:"appId"`
	On         *bool  `json:"on"`
	StateToken string `json:"stateToken,omitempty"`
}

const (
	errSwitchNoSSO  ssoRefusal = "This app doesn't sign people in with a Rasputin account, so there is no sign-in to switch."
	errSwitchStale  ssoRefusal = "This app changed since its sign-in warning was shown, so sign-in was not turned on. Turn it on again to see the warning."
	errSwitchMoved  ssoRefusal = "This app changed while its sign-in was being switched off, so nothing changed. Try again."
	errSwitchRecord ssoRefusal = "This app's sign-in switch could not be saved, so nothing changed. Try again."
)

// SSOSwitchToken is app's switch state token: it changes when the app's
// compose, its sign-in block or its switch does, so a confirmation given for
// one state never switches another.
func SSOSwitchToken(app *App) string {
	sso, _ := json.Marshal(app.SSO)
	ssoSum := sha256.Sum256(sso)
	sum := sha256.Sum256([]byte(strings.Join([]string{
		SSOSwitchKind, app.ID, app.ComposeSHA256, strconv.FormatBool(app.SSOOff), hex.EncodeToString(ssoSum[:]),
	}, "\n")))
	return hex.EncodeToString(sum[:])
}

// SSOSwitchNeedsConfirm reports whether switching app's sign-in to on with
// token needs the owner's acknowledgement first: turning it on without the
// current token does; turning it off never does.
func SSOSwitchNeedsConfirm(app *App, on bool, token string) bool {
	if !on {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(token), []byte(SSOSwitchToken(app))) != 1
}

// SSOState is an app's sign-in as GET /api/apps/{id}/sso shows it: whether
// it is on, how its settings reach it, its client kind, and the two values a
// manual app's owner pastes into it. It never holds a secret.
type SSOState struct {
	On       bool   `json:"on"`
	Delivery string `json:"delivery"`
	Client   string `json:"client"`
	Issuer   string `json:"issuer"`
	ClientID string `json:"clientId"`
	// AdminsFirst is the administrators-first window of an app whose tile
	// makes its first user its administrator: "open" until the app door has
	// seen its first sign-in, then "closed"; absent for any other app
	// (geekdojo/geekdojo-brain#1028).
	AdminsFirst string `json:"adminsFirst,omitempty"`
	// SignOut is what signing a person out does to the app's own session,
	// the one declared value (SignOutOf, geekdojo/geekdojo-brain#1029).
	SignOut SignOut `json:"signOut"`
}

// The administrators-first window's two states, as SSOState names them.
const (
	AdminsFirstOpen   = "open"
	AdminsFirstClosed = "closed"
)

// SSOStateOf is app's sign-in state under issuer, false for an app whose
// tile does not sign people in.
func SSOStateOf(app *App, issuer string) (SSOState, bool) {
	if app.SSO == nil {
		return SSOState{}, false
	}
	st := SSOState{On: signInOn(app), Delivery: app.SSO.Delivery, Client: app.SSO.Client,
		Issuer: issuer, ClientID: flows.AppClientID(app.ID), SignOut: SignOutOf(app.SSO)}
	switch {
	case adminsFirst(app):
		st.AdminsFirst = AdminsFirstOpen
	case app.SSO.FirstUserIsAdmin:
		st.AdminsFirst = AdminsFirstClosed
	}
	return st, true
}

// parseSSOSwitchSpec decodes an app.sso spec strictly.
func parseSSOSwitchSpec(raw json.RawMessage) (*SSOSwitchSpec, error) {
	var spec SSOSwitchSpec
	if err := decodeStrict(raw, &spec); err != nil {
		return nil, err
	}
	if err := checkSpecAppID(spec.AppID); err != nil {
		return nil, err
	}
	if spec.On == nil {
		return nil, errors.New("on is required")
	}
	return &spec, nil
}

func ssoSwitchSpecAppID(raw json.RawMessage) (string, error) {
	spec, err := parseSSOSwitchSpec(raw)
	if err != nil {
		return "", err
	}
	return spec.AppID, nil
}

// SSOSwitchWorkflow is app.sso: load, switch, then the deploy family's
// sso_client, push and leaf. It refuses a nil collaborator the shared steps
// need, returning the zero Workflow.
func SSOSwitchWorkflow(store *Store, inv *inventory.Store, nc *nats.Conn, rotate LeafRotator, secrets SecretSource, identity AppIdentity, platform platformSource, sso *SSOClients) (jobs.Workflow, error) {
	const kind = SSOSwitchKind
	if err := requireSecretSource(kind, secrets); err != nil {
		return jobs.Workflow{}, err
	}
	if err := requireSSO(kind, sso); err != nil {
		return jobs.Workflow{}, err
	}
	if err := requirePlatform(kind, platform); err != nil {
		return jobs.Workflow{}, err
	}
	return jobs.Workflow{
		Kind: kind,
		Steps: []jobs.WorkflowStep{
			{Name: "load", Timeout: 2 * time.Second, Do: func(sc *jobs.StepCtx) (json.RawMessage, error) {
				app, err := loadAppFor(sc, store, inv, ssoSwitchSpecAppID)
				if err != nil {
					return nil, err
				}
				return json.Marshal(map[string]string{"appId": app.ID, "targetNode": app.TargetNode})
			}},
			{Name: "switch", Timeout: 2 * time.Second, Do: ssoSwitchStep(store)},
			sso.ssoClientStep(ssoSwitchSpecAppID),
			// The push's backstop, as DeployWorkflow's: the real deadline is
			// the app's own budget, applied inside the step.
			{Name: "push", Timeout: proto.AppDeployRPCFor(int(proto.AppDeployWorkMax.Seconds())), Do: pushStep(store, inv, nc, ssoSwitchSpecAppID, secrets, identity, platform)},
			{Name: "leaf", Timeout: 15 * time.Second, Do: leafStep(store, inv, nc, rotate, ssoSwitchSpecAppID)},
		},
	}, nil
}

// ssoSwitchStep checks the token again against the row as it is now when
// sign-in is being turned on, then records the switch, only while the
// compose is still the one checked.
func ssoSwitchStep(store *Store) jobs.DoFn {
	return func(sc *jobs.StepCtx) (json.RawMessage, error) {
		spec, err := parseSSOSwitchSpec(sc.Spec)
		if err != nil {
			return nil, err
		}
		app, err := store.Get(sc.Ctx, spec.AppID)
		if err != nil {
			return nil, errReadApp
		}
		if app == nil {
			return nil, fmt.Errorf("app %q not found", spec.AppID)
		}
		if app.SSO == nil {
			return nil, errSwitchNoSSO
		}
		on := *spec.On
		if SSOSwitchNeedsConfirm(app, on, spec.StateToken) {
			return nil, errSwitchStale
		}
		switch err := store.SetSSOOff(sc.Ctx, app.ID, app.ComposeSHA256, !on); {
		case errors.Is(err, sql.ErrNoRows) && on:
			return nil, errSwitchStale
		case errors.Is(err, sql.ErrNoRows):
			return nil, errSwitchMoved
		case err != nil:
			sc.Log("error", fmt.Sprintf("record the sign-in switch of %s: %v", app.ID, err))
			return nil, errSwitchRecord
		}
		return json.Marshal(map[string]any{"appId": app.ID, "on": on})
	}
}
