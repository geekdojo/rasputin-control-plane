package logoutrelay

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth/idtoken"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/secret"
	"github.com/nats-io/nats.go"
)

// Targets resolves an app client's delivery target (*apps.SignInApps).
type Targets interface {
	BackchannelTarget(ctx context.Context, clientID string) (apps.Target, bool, error)
}

// Runner submits the relay's system job (*jobs.Runner).
type Runner interface {
	SubmitPrepared(ctx context.Context, kind string, spec any, createdBy string, prepare func(jobID string) error) (*jobs.Job, error)
}

// Bus is the bus request the relay makes of an agent (*nats.Conn).
type Bus interface {
	RequestWithContext(ctx context.Context, subj string, data []byte) (*nats.Msg, error)
}

// Silence reads why a node-scoped request drew no responder
// (*inventory.Store).
type Silence interface {
	ExplainNoResponder(ctx context.Context, subject string) inventory.NoResponder
}

// RelayDeps are a Relay's collaborators. NewRelay refuses a nil one.
type RelayDeps struct {
	Targets Targets
	// Verifiers builds the verifier for one app client at the app door's
	// issuer, with no I/O (idtoken.New over the loopback key client).
	Verifiers func(clientID string) (*idtoken.Verifier, error)
	Runner    Runner
	Held      *accounts.Held
	Reg       *Register
	Bus       Bus
	Silence   Silence
	Log       *slog.Logger
}

// Relay verifies app clients' logout tokens and delivers each through one
// app.backchannel_logout job.
type Relay struct {
	d   RelayDeps
	log *slog.Logger

	mu        sync.Mutex
	verifiers map[string]*idtoken.Verifier
}

// createdBy is the relay job's submitter.
const createdBy = "identity-logout-relay"

// The relay's bounds. Each only bounds I/O or marks work gone far outside
// normal; none decides a state (ARCH-FACTS).
const (
	// logoutRelayRequestTimeout bounds the bus request to the agent, above
	// the agent's own post bound so its answer arrives first.
	logoutRelayRequestTimeout = 15 * time.Second
	// relayStepTimeout bounds the deliver step: a store read, the bus
	// request and an inventory read.
	relayStepTimeout = 30 * time.Second
)

// NewRelay checks d and returns the Relay. It does no I/O.
func NewRelay(d RelayDeps) (*Relay, error) {
	if d.Targets == nil || d.Verifiers == nil || d.Runner == nil || d.Held == nil || d.Reg == nil || d.Bus == nil ||
		d.Silence == nil || d.Log == nil {
		return nil, errors.New("logoutrelay: NewRelay: a collaborator is nil")
	}
	return &Relay{d: d, log: d.Log.With("component", "logoutrelay"), verifiers: map[string]*idtoken.Verifier{}}, nil
}

// Target is clientID's delivery target and whether it is one: an installed
// app that declares back-channel logout and has a client and a web port.
func (r *Relay) Target(ctx context.Context, clientID string) (apps.Target, bool, error) {
	return r.d.Targets.BackchannelTarget(ctx, clientID)
}

// verifier is clientID's verifier, built once.
func (r *Relay) verifier(clientID string) (*idtoken.Verifier, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if v, ok := r.verifiers[clientID]; ok {
		return v, nil
	}
	v, err := r.d.Verifiers(clientID)
	if err != nil {
		return nil, err
	}
	r.verifiers[clientID] = v
	return v, nil
}

// refusedError is a token the relay refused; reason is the log's reason
// field: token or keys_unavailable.
type refusedError struct{ reason string }

func (e refusedError) Error() string {
	return "logoutrelay: the logout token was refused (" + e.reason + ")"
}

// Spec is an app.backchannel_logout job's spec: the app id, and nothing
// that could carry the token.
type Spec struct {
	AppID string `json:"appId"`
}

// Accept verifies raw for target's client (aud is app-<id>) and submits its relay job,
// returning the job's id. owned reports whether the relay took raw: once it
// has, the caller must not destroy it. A refused token is a refusedError;
// any other error is a relay that could not start.
func (r *Relay) Accept(ctx context.Context, target apps.Target, raw secret.Value) (jobID string, owned bool, err error) {
	clientID := flows.AppClientID(target.AppID)
	v, err := r.verifier(clientID)
	if err != nil {
		return "", false, fmt.Errorf("logoutrelay: the verifier of %s: %w", clientID, err)
	}
	claims, err := v.Logout(ctx, raw)
	if err != nil {
		reason := "token"
		if errors.Is(err, idtoken.ErrUnavailable) {
			reason = "keys_unavailable"
		}
		return "", false, refusedError{reason: reason}
	}
	prepared := ""
	job, err := r.d.Runner.SubmitPrepared(ctx, KindBackchannelLogout, Spec{AppID: target.AppID}, createdBy, func(id string) error {
		// The job owns the token from here: no copy, no Reveal (F-1029-04).
		r.d.Held.Put(id, raw)
		r.d.Reg.attribute(claims.Subject, id, target.Name)
		prepared = id
		return nil
	})
	if err != nil {
		if prepared != "" {
			// No job will run under the id, and OnTerminal will not fire, so
			// the token and the handle are discarded here (F-1029-06).
			r.d.Held.Drop(prepared)
			r.d.Reg.finish(prepared, accounts.Unreachable)
			return "", true, fmt.Errorf("logoutrelay: submit the relay of %s: %w", target.AppID, err)
		}
		return "", false, fmt.Errorf("logoutrelay: submit the relay of %s: %w", target.AppID, err)
	}
	return job.ID, true, nil
}
