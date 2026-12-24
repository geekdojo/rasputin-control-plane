package outside

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/api/door/policy"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/converge"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secrets"
	"github.com/geekdojo/rasputin-control-plane/api/internal/setup"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// deviceKind is the secret store tree the outside apps' secrets live under,
// devices/outside-apps/<client id>.
const deviceKind = "outside-apps"

// actor is the service's one actor at the secrets service.
var actor = secrets.DeviceActor(deviceKind)

// store is the slice of *Store the service uses.
type store interface {
	List(ctx context.Context) ([]Row, error)
	Get(ctx context.Context, seq int64) (Row, error)
	ByClientID(ctx context.Context, clientID string) (Row, error)
	ByJob(ctx context.Context, jobID string) (Row, error)
	ClientIDTaken(ctx context.Context, clientID string) (bool, error)
	Insert(ctx context.Context, r Row) (Row, error)
	Update(ctx context.Context, r Row) error
	SetState(ctx context.Context, seq int64, state string) error
	Delete(ctx context.Context, seq int64) error
}

// Clients writes and removes a client in the identity service
// (converge.Converger, through the composition root's late binding).
type Clients interface {
	EnsureClientRules(ctx context.Context, want flows.AppClientRules) (converge.AppClientOutcome, error)
	RemoveAppClient(ctx context.Context, clientID string) error
}

// Secrets is the secrets service as the outside apps use it
// (*secrets.Service).
type Secrets interface {
	Read(ctx context.Context, a secrets.Actor, r secrets.Ref) (secrets.Secret, error)
	Create(ctx context.Context, a secrets.Actor, r secrets.Ref, v secret.Value) (int, error)
	Replace(ctx context.Context, a secrets.Actor, r secrets.Ref, v secret.Value) (int, error)
	Delete(ctx context.Context, a secrets.Actor, r secrets.Ref) error
}

// Vault is the identity service's file vault, keyed by client id
// (*vault.Vault).
type Vault interface {
	PutClient(clientID string, value secret.Value) error
	RemoveClient(clientID string) error
	MaterializedClient(clientID string) bool
}

// GroupApps is the groups' side of a client: its group-app rows' removal,
// and the sync a groups client's creation makes due.
type GroupApps interface {
	RemoveClient(ctx context.Context, clientID string) error
	GroupsClientCreated(ctx context.Context, clientID string)
}

// Held holds a job's secret beside it, never in its spec (*accounts.Held).
type Held interface {
	Put(jobID string, v secret.Value)
	Take(jobID string) (secret.Value, bool)
	Drop(jobID string)
}

// Runner submits a person's job.
type Runner interface {
	SubmitFor(ctx context.Context, by authz.Submitter, kind string, spec any, prepare func(jobID string) error) (*jobs.Job, error)
}

// Deps are the service's collaborators, from the composition root. New
// refuses a missing one.
type Deps struct {
	Store     store
	Clients   Clients
	Secrets   Secrets
	Vault     Vault
	GroupApps GroupApps
	Held      Held
	Runner    Runner
	// StoreReady answers nil while the cluster's secret store is ready for
	// a client secret.
	StoreReady func(ctx context.Context) error
	Now        func() time.Time
	Log        *slog.Logger
}

// Service is the outside apps' business service.
type Service struct {
	d   Deps
	log *slog.Logger
}

// New checks d and returns the service. It does no I/O.
func New(d Deps) (*Service, error) {
	if d.Store == nil || d.Clients == nil || d.Secrets == nil || d.Vault == nil || d.GroupApps == nil || d.Held == nil ||
		d.Runner == nil || d.StoreReady == nil || d.Now == nil || d.Log == nil {
		return nil, errors.New("outside: New: a collaborator is missing")
	}
	return &Service{d: d, log: d.Log.With("component", "identity")}, nil
}

// secretRef is clientID's secret reference.
func secretRef(clientID string) (secrets.Ref, error) {
	return secrets.DeviceSecret(deviceKind, clientID)
}

// Submit submits kind for by with pl's secret held beside the job, put
// before the job's first step can run. Submit owns pl: a submission that
// fails destroys what it held.
func (s *Service) Submit(ctx context.Context, by authz.Submitter, kind string, pl *Payload) (*jobs.Job, error) {
	id := ""
	j, err := s.d.Runner.SubmitFor(ctx, by, kind, pl.Spec, func(jobID string) error {
		id = jobID
		if pl.held.Len() > 0 {
			s.d.Held.Put(jobID, pl.held)
		}
		return nil
	})
	if err != nil {
		if id != "" {
			s.d.Held.Drop(id)
		} else {
			pl.Destroy()
		}
		return nil, err
	}
	return j, nil
}

// SubmitRemove submits identity.clients.remove for by.
func (s *Service) SubmitRemove(ctx context.Context, by authz.Submitter, spec RemoveSpec) (*jobs.Job, error) {
	return s.d.Runner.SubmitFor(ctx, by, KindRemove, spec, nil)
}

// View is one outside app as the api lists it: never a secret.
type View struct {
	ID         string `json:"id"`
	ClientID   string `json:"clientId"`
	Name       string `json:"name"`
	Kind       string `json:"kind,omitempty"`
	Protocol   string `json:"protocol,omitempty"`
	Shape      string `json:"shape,omitempty"`
	State      string `json:"state,omitempty"`
	SecretSet  bool   `json:"secretSet"`
	Settings   *Spec  `json:"settings,omitempty"`
	Unreadable bool   `json:"unreadable,omitempty"`
}

// rowFault logs a row fault's one ERROR record.
func (s *Service) rowFault(ctx context.Context, r Row, field string) {
	s.log.LogAttrs(ctx, slog.LevelError, "An outside app's settings can't be read, so it doesn't sign anyone in.",
		slog.String("event", "identity.outside.row_unreadable"), slog.String("client_id", r.ClientID), slog.String("field", field))
}

// List is every outside app. A row fault is listed as unreadable, with its
// id, client id and name only, so it can be removed.
func (s *Service) List(ctx context.Context) ([]View, error) {
	rows, err := s.d.Store.List(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]View, 0, len(rows))
	for _, r := range rows {
		a, fault := classify(r)
		if fault != "" {
			s.rowFault(ctx, r, fault)
			out = append(out, View{ID: r.ID(), ClientID: r.ClientID, Name: r.Name, Unreadable: true})
			continue
		}
		spec := a.spec
		out = append(out, View{ID: r.ID(), ClientID: r.ClientID, Name: spec.Name, Kind: r.Kind, Protocol: r.Protocol,
			Shape: r.Shape, State: r.State, SecretSet: r.SecretSet, Settings: &spec})
	}
	return out, nil
}

// GroupApp is an outside app a group can list.
type GroupApp struct {
	ClientID, Name string
	Groups         bool
}

// GroupApps is every ready outside server, by shape. A row fault is left
// out; a store read error is returned.
func (s *Service) GroupApps(ctx context.Context) ([]GroupApp, error) {
	rows, err := s.d.Store.List(ctx)
	if err != nil {
		return nil, err
	}
	var out []GroupApp
	for _, r := range rows {
		a, fault := classify(r)
		if fault != "" {
			s.rowFault(ctx, r, fault)
			continue
		}
		if r.State != StateReady || r.Kind != KindServer {
			continue
		}
		out = append(out, GroupApp{ClientID: r.ClientID, Name: a.spec.Name, Groups: r.Shape == ShapeGroups})
	}
	return out, nil
}

// Bindings is each ready or removing outside client's flow: a device's
// NetworkDevices, a server's AppClients (R117). A row fault is left out with
// no error, so one unreadable row refuses only its own client; a store read
// error is returned, never a map.
func (s *Service) Bindings(ctx context.Context) (map[string]flows.Variant, error) {
	rows, err := s.d.Store.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("outside: the bindings: %w", err)
	}
	out := map[string]flows.Variant{}
	for _, r := range rows {
		a, fault := classify(r)
		if fault != "" {
			s.rowFault(ctx, r, fault)
			continue
		}
		if r.State == StateReady || r.State == StateRemoving {
			out[r.ClientID] = a.binding()
		}
	}
	return out, nil
}

// AppClient answers whether clientID is a ready outside client (R118). A row
// fault, or a store read error, is an error for that id alone, which the
// door refuses. SecretPaused is a confidential client whose vault entry this
// process has not written.
func (s *Service) AppClient(ctx context.Context, clientID string) (policy.AppClient, bool, error) {
	r, err := s.d.Store.ByClientID(ctx, clientID)
	switch {
	case errors.Is(err, ErrNotFound):
		return policy.AppClient{}, false, nil
	case err != nil:
		return policy.AppClient{}, false, fmt.Errorf("outside: the client: %w", err)
	}
	a, fault := classify(r)
	if fault != "" {
		s.rowFault(ctx, r, fault)
		return policy.AppClient{}, false, fmt.Errorf("outside: the client %s is unreadable (%s)", clientID, fault)
	}
	if r.State != StateReady {
		return policy.AppClient{}, false, nil
	}
	return policy.AppClient{SecretPaused: a.confidential() && !s.d.Vault.MaterializedClient(clientID)}, true, nil
}

// MaterializeAll writes every ready confidential client's vault entry from
// the secret store, once at start. A row fault is skipped; a failure leaves
// that client paused and is logged at WARN with its code.
func (s *Service) MaterializeAll(ctx context.Context) {
	rows, err := s.d.Store.List(ctx)
	if err != nil {
		s.log.LogAttrs(ctx, slog.LevelWarn, "The outside apps could not be read to write their sign-in secrets.",
			slog.String("event", "identity.outside.vault_materialize_failed"), slog.String("client_id", ""),
			slog.String("code", "store_read"), slog.String("err", err.Error()))
		return
	}
	for _, r := range rows {
		a, fault := classify(r)
		if fault != "" || r.State != StateReady || !a.confidential() || !r.SecretSet {
			continue
		}
		fail := func(code string, err error) {
			s.log.LogAttrs(ctx, slog.LevelWarn, "An outside app's sign-in secret could not be written to the vault, so its sign-in stays paused.",
				slog.String("event", "identity.outside.vault_materialize_failed"), slog.String("client_id", r.ClientID),
				slog.String("code", code), slog.String("err", err.Error()))
		}
		ref, err := secretRef(r.ClientID)
		if err != nil {
			fail("ref", err)
			continue
		}
		sec, err := s.d.Secrets.Read(ctx, actor, ref)
		if err != nil {
			fail("secret_read", err)
			continue
		}
		err = s.d.Vault.PutClient(r.ClientID, sec.Value)
		sec.Value.Destroy()
		if err != nil {
			fail("vault_write", err)
		}
	}
}

// The mode sentences (ARCH-PARITY: the api states them, the UI renders them).
const (
	requirementRouter     = "Outside servers must trust this system's certificate: install it on the server."
	requirementLANPeer    = "Outside servers must trust this system's certificate, and reach the sign-in address: add one router setting that sends %s names to this system, or join the server to the private network."
	requirementSubSegment = "Outside servers on the protected segment must trust this system's certificate. A server on your main network can't reach Rasputin sign-in yet."
	requirementUnset      = "This system's network mode isn't set, so what an outside server needs can't be stated yet."
	noteUnraid            = "Unraid can't use Rasputin sign-in yet: it has no lasting way to trust this system's certificate."
)

// Requirement is what an outside server needs in network mode mode, for the
// cluster's domain.
func (s *Service) Requirement(mode setup.Mode, domain string) string {
	switch mode {
	case setup.ModeRouter:
		return requirementRouter
	case setup.ModeLANPeer:
		return fmt.Sprintf(requirementLANPeer, domain)
	case setup.ModeSubSegment:
		return requirementSubSegment
	}
	return requirementUnset
}

// Notes are the notes the APPS page shows beside the requirement.
func (s *Service) Notes() []string { return []string{noteUnraid} }
