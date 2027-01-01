package poolscope

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"sync/atomic"

	"github.com/actions/scaleset"

	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/runnerpool/internal/ghclient"
)

// The ways Connect and Admit refuse. Each is wrapped with %w; none carries
// a token.
var (
	// ErrNameCollision: a set this coordinator does not own already has the
	// target's name in the target's group.
	ErrNameCollision = errors.New("poolscope: a scale set this pool does not own has the name")
	// ErrOwnedSetChanged: a recorded set now has another name or group.
	ErrOwnedSetChanged = errors.New("poolscope: a scale set this pool created has changed")
	// ErrScopeMismatch: the Actions service does not report the group the
	// api checked, or reports it as the Default group, or the ledger
	// records another account's sets.
	ErrScopeMismatch = errors.New("poolscope: the Actions service does not agree with the checked scope")
	// ErrGroupLookup: the Actions service's runner group lookup failed
	// (transport, a 5xx or 429, or a reply naming no single group), so it
	// gave no verdict on the scope. It is wrapped with ErrScopeMismatch and
	// the lookup's own error; Connect can be retried. scaleset v0.5.0 returns
	// a 5xx and a reply of no group as the same untyped error
	// (client.go GetRunnerGroupByName, errors.go newRequestResponseError),
	// so the two cannot be told apart.
	ErrGroupLookup = errors.New("poolscope: the Actions service's runner group lookup failed")
	// ErrScopeChanged: the api's scope is still accepted but differs from
	// the one Connect connected to; every later Admit refuses.
	ErrScopeChanged = errors.New("poolscope: the runner scope changed since the pool connected")
)

// ScaleSetAPI is the scale set calls Connect makes. *scaleset.Client
// satisfies it.
type ScaleSetAPI interface {
	GetRunnerGroupByName(ctx context.Context, name string) (*scaleset.RunnerGroup, error)
	GetRunnerScaleSetByID(ctx context.Context, id int) (*scaleset.RunnerScaleSet, error)
	GetRunnerScaleSet(ctx context.Context, runnerGroupID int, name string) (*scaleset.RunnerScaleSet, error)
	CreateRunnerScaleSet(ctx context.Context, set *scaleset.RunnerScaleSet) (*scaleset.RunnerScaleSet, error)
}

// ClientFactory is the scale set client for one target. The coordinator's
// composition root builds it over ghclient.NewClient with the target's
// ConfigURL.
type ClientFactory func(proto.ScaleSetTarget) (ScaleSetAPI, error)

// Deps is everything a Reconciler needs. NewReconciler refuses a nil field.
type Deps struct {
	Source    ghclient.TokenSource
	Clients   ClientFactory
	Ledger    Ledger
	GitHubURL *url.URL
	Log       *slog.Logger
}

// Reconciler connects the pool to its scale sets.
type Reconciler struct {
	d Deps
}

// NewReconciler builds a Reconciler over d.
func NewReconciler(d Deps) (*Reconciler, error) {
	switch {
	case d.Source == nil:
		return nil, errors.New("poolscope: NewReconciler: the token source is nil")
	case d.Clients == nil:
		return nil, errors.New("poolscope: NewReconciler: the client factory is nil")
	case d.Ledger == nil:
		return nil, errors.New("poolscope: NewReconciler: the ledger is nil")
	case d.GitHubURL == nil:
		return nil, errors.New("poolscope: NewReconciler: the GitHub URL is nil")
	case d.Log == nil:
		return nil, errors.New("poolscope: NewReconciler: the logger is nil")
	}
	return &Reconciler{d: d}, nil
}

// OwnedSet is one scale set the pool runs: its target, its Actions service
// ID, and the kind of group it serves.
type OwnedSet struct {
	Key           string
	ScaleSetID    int
	Name          string
	RunnerGroupID int64
	Kind          string
	ConfigURL     string
}

// Connection is the pool's scale sets for one checked scope, and the
// admission seam over that scope. It is safe for concurrent use.
type Connection struct {
	// Sets are the scope's sets, private first: the one unit the pool runs
	// listeners for under its one cap.
	Sets []OwnedSet
	// Orphaned are ledger entries for targets no longer in the scope. They
	// stay recorded; removing them is the owner's.
	Orphaned []OwnedEntry

	source  ghclient.TokenSource
	log     *slog.Logger
	key     string
	latched atomic.Bool
}

// scopeKey is what an admission compares: the installation and the whole
// checked scope (account, kind, name, each group's ID, kind, public access,
// pins and members, and each repository's visibility).
func scopeKey(t ghclient.InstallationToken) string {
	b, _ := json.Marshal(struct {
		InstallationID int64             `json:"installationId"`
		Scope          proto.GitHubScope `json:"scope"`
	}{t.InstallationID, t.Scope})
	return string(b)
}

// Connect gets one checked scope from the api and reuses or creates the
// scale set of each of its targets. It first checks every organization
// target's group against the Actions service, then resolves every target
// (its recorded set reused, or its name checked free in its group), so a
// mismatch or a collision in any target creates nothing; then it creates
// the missing sets, recording each before the next. Any failure fails the
// whole Connect: nothing admits on part of a scope, and nothing is deleted.
func (r *Reconciler) Connect(ctx context.Context) (*Connection, error) {
	tok, err := r.d.Source.Token(ctx)
	if err != nil {
		return nil, fmt.Errorf("poolscope: connect: %w", err)
	}
	tok.Token.Destroy()
	sc := tok.Scope
	targets, err := sc.Targets(r.d.GitHubURL)
	if err != nil {
		reason := ""
		var se *proto.ScopeInvalidError
		if errors.As(err, &se) {
			reason = se.Reason
		}
		r.d.Log.LogAttrs(ctx, slog.LevelWarn, "the checked runner scope gives no scale set targets",
			slog.String("component", "poolscope"), slog.String("event", "poolscope.scope_invalid"),
			slog.String("reason", reason), slog.String("kind", sc.Kind), slog.Int64("account_id", sc.Account.ID))
		return nil, fmt.Errorf("poolscope: connect: %w", err)
	}
	owned, err := r.d.Ledger.Load(ctx)
	if err != nil {
		return nil, err
	}
	if len(owned.Sets) > 0 && owned.AccountID != sc.Account.ID {
		r.mismatch(ctx, "", "the ledger records another account's sets",
			slog.Int64("recorded_account_id", owned.AccountID), slog.Int64("account_id", sc.Account.ID),
			slog.String("remedy", "the ledger secret "+LedgerName+" records scale sets of another account; "+
				"revoke that account's runner pool and clear the ledger secret before binding a different account"))
		return nil, fmt.Errorf("%w: the ledger records sets of account %d", ErrScopeMismatch, owned.AccountID)
	}
	owned.AccountID, owned.InstallationID = sc.Account.ID, tok.InstallationID

	clients := make([]ScaleSetAPI, len(targets))
	for i, t := range targets {
		if clients[i], err = r.d.Clients(t); err != nil {
			return nil, fmt.Errorf("poolscope: the scale set client for %s: %w", t.Key, err)
		}
	}
	for i, t := range targets {
		if sc.Kind != proto.GitHubScopeOrganization {
			continue
		}
		g, err := clients[i].GetRunnerGroupByName(ctx, t.RunnerGroupName)
		if err != nil || g == nil {
			r.mismatch(ctx, t.Key, "the Actions service's runner group lookup failed")
			return nil, fmt.Errorf("%w: %w: runner group %d (%s): %w", ErrScopeMismatch, ErrGroupLookup, t.RunnerGroupID, t.Key, lookupCause(err))
		}
		if int64(g.ID) != t.RunnerGroupID || g.IsDefault {
			r.mismatch(ctx, t.Key, "the Actions service does not report the runner group as the checked, non-default group")
			return nil, fmt.Errorf("%w: runner group %d (%s)", ErrScopeMismatch, t.RunnerGroupID, t.Key)
		}
	}

	c := &Connection{source: r.d.Source, log: r.d.Log, key: scopeKey(tok)}
	sets := make([]OwnedSet, len(targets))
	for i, t := range targets {
		if sets[i], owned, err = r.resolve(ctx, clients[i], t, owned); err != nil {
			return nil, err
		}
	}
	for i, t := range targets {
		if sets[i].ScaleSetID == 0 {
			if sets[i], owned, err = r.create(ctx, clients[i], t, owned); err != nil {
				return nil, err
			}
		}
	}
	c.Sets = sets
	in := map[string]bool{}
	for _, t := range targets {
		in[t.Key] = true
	}
	for _, e := range owned.Sets {
		if !in[e.Key] {
			c.Orphaned = append(c.Orphaned, e)
			r.d.Log.LogAttrs(ctx, slog.LevelWarn, "a scale set this pool created is no longer in the runner scope; it is kept",
				slog.String("component", "poolscope"), slog.String("event", "poolscope.orphaned"),
				slog.String("key", e.Key), slog.Int("scale_set_id", e.ScaleSetID), slog.Int64("runner_group_id", e.RunnerGroupID))
		}
	}
	return c, nil
}

// setAttrs are a target's fields in the poolscope records.
func setAttrs(t proto.ScaleSetTarget, extra ...slog.Attr) []slog.Attr {
	return append([]slog.Attr{slog.String("component", "poolscope"), slog.String("key", t.Key),
		slog.Int64("runner_group_id", t.RunnerGroupID), slog.String("name", t.Name), slog.String("set_kind", t.Kind)}, extra...)
}

// resolve is t's set when the ledger records it and it is unchanged (a
// positive ScaleSetID), or the target to create (ScaleSetID 0) once the
// name is checked free in t's group. A recorded set that is gone is dropped
// from the ledger it returns.
func (r *Reconciler) resolve(ctx context.Context, cl ScaleSetAPI, t proto.ScaleSetTarget, owned Owned) (OwnedSet, Owned, error) {
	out := OwnedSet{Key: t.Key, Name: t.Name, RunnerGroupID: t.RunnerGroupID, Kind: t.Kind, ConfigURL: t.ConfigURL}
	if e, ok := owned.entry(t.Key); ok {
		got, err := cl.GetRunnerScaleSetByID(ctx, e.ScaleSetID)
		switch {
		case errors.Is(err, scaleset.NotFoundError) || err == nil && got == nil:
			// The recorded set is gone; it is created again.
			owned = owned.without(t.Key)
		case err != nil:
			return OwnedSet{}, owned, fmt.Errorf("poolscope: read scale set %d (%s): %w", e.ScaleSetID, t.Key, err)
		case got.Name == t.Name && e.Name == t.Name && int64(got.RunnerGroupID) == t.RunnerGroupID:
			out.ScaleSetID = got.ID
			r.d.Log.LogAttrs(ctx, slog.LevelInfo, "scale set reused", setAttrs(t, slog.String("event", "poolscope.reused"), slog.Int("scale_set_id", got.ID))...)
			return out, owned, nil
		default:
			r.d.Log.LogAttrs(ctx, slog.LevelError, "a scale set this pool created has another name or group; nothing was changed",
				setAttrs(t, slog.String("event", "poolscope.owned_set_changed"), slog.Int("scale_set_id", e.ScaleSetID))...)
			return OwnedSet{}, owned, fmt.Errorf("%w: scale set %d (%s)", ErrOwnedSetChanged, e.ScaleSetID, t.Key)
		}
	}
	foreign, err := cl.GetRunnerScaleSet(ctx, int(t.RunnerGroupID), t.Name)
	if err != nil {
		return OwnedSet{}, owned, fmt.Errorf("poolscope: look up %q in runner group %d: %w", t.Name, t.RunnerGroupID, err)
	}
	if foreign != nil {
		r.d.Log.LogAttrs(ctx, slog.LevelWarn, "a scale set this pool does not own has the name; nothing was created",
			setAttrs(t, slog.String("event", "poolscope.name_collision"), slog.Int("foreign_scale_set_id", foreign.ID))...)
		return OwnedSet{}, owned, fmt.Errorf("%w: %q in runner group %d", ErrNameCollision, t.Name, t.RunnerGroupID)
	}
	return out, owned, nil
}

// create creates t's set and records it before it returns. There is no
// rollback delete: a set that was created but not recorded is logged for
// the owner to remove.
func (r *Reconciler) create(ctx context.Context, cl ScaleSetAPI, t proto.ScaleSetTarget, owned Owned) (OwnedSet, Owned, error) {
	created, err := cl.CreateRunnerScaleSet(ctx, &scaleset.RunnerScaleSet{Name: t.Name, RunnerGroupID: int(t.RunnerGroupID),
		RunnerSetting: ghclient.RunnerSetting()})
	if err != nil {
		return OwnedSet{}, owned, fmt.Errorf("poolscope: create %q in runner group %d: %w", t.Name, t.RunnerGroupID, err)
	}
	if created == nil || created.ID <= 0 {
		return OwnedSet{}, owned, fmt.Errorf("poolscope: create %q in runner group %d: the answer holds no scale set ID", t.Name, t.RunnerGroupID)
	}
	owned.Sets = append(owned.Sets, OwnedEntry{Key: t.Key, ScaleSetID: created.ID, Name: t.Name, RunnerGroupID: t.RunnerGroupID})
	if err := r.d.Ledger.Save(ctx, owned); err != nil {
		r.d.Log.LogAttrs(ctx, slog.LevelError, "a scale set was created but not recorded; remove it by hand before connecting again",
			setAttrs(t, slog.String("event", "poolscope.save_failed"), slog.Int("scale_set_id", created.ID), slog.String("error", err.Error()))...)
		return OwnedSet{}, owned, fmt.Errorf("poolscope: record scale set %d (%s): %w", created.ID, t.Key, err)
	}
	r.d.Log.LogAttrs(ctx, slog.LevelInfo, "scale set created", setAttrs(t, slog.String("event", "poolscope.created"), slog.Int("scale_set_id", created.ID))...)
	return OwnedSet{Key: t.Key, ScaleSetID: created.ID, Name: t.Name, RunnerGroupID: t.RunnerGroupID, Kind: t.Kind, ConfigURL: t.ConfigURL}, owned, nil
}

// mismatch logs one scope_mismatch record.
// lookupCause is a group lookup's error, or one saying it named no group.
func lookupCause(err error) error {
	if err == nil {
		return errors.New("poolscope: the lookup named no group")
	}
	return err
}

func (r *Reconciler) mismatch(ctx context.Context, key, why string, extra ...slog.Attr) {
	attrs := append([]slog.Attr{slog.String("component", "poolscope"), slog.String("event", "poolscope.scope_mismatch"),
		slog.String("key", key), slog.String("why", why)}, extra...)
	r.d.Log.LogAttrs(ctx, slog.LevelWarn, "the Actions service does not agree with the checked runner scope; nothing was created", attrs...)
}

// Admit is the seam before each new admission: it gets the api's current
// checked scope and destroys the token. A refusal of any kind (the relay,
// the api's scope check, an unreadable reply) refuses this admission only.
// An accepted scope that differs from the connected one latches
// ErrScopeChanged: this and every later Admit refuse until a new Connect.
func (c *Connection) Admit(ctx context.Context) error {
	if c.latched.Load() {
		return ErrScopeChanged
	}
	tok, err := c.source.Token(ctx)
	if err != nil {
		attrs := []slog.Attr{slog.String("component", "poolscope"), slog.String("event", "poolscope.admission_refused")}
		var re *ghclient.RelayError
		if errors.As(err, &re) {
			attrs = append(attrs, slog.Int("status", re.Status), slog.String("code", re.Code), slog.String("correlation_id", re.CorrelationID))
		}
		c.log.LogAttrs(ctx, slog.LevelWarn, "the api did not give a checked runner scope; this admission is refused", attrs...)
		return fmt.Errorf("poolscope: admission refused: %w", err)
	}
	tok.Token.Destroy()
	if scopeKey(tok) != c.key {
		if c.latched.CompareAndSwap(false, true) {
			c.log.LogAttrs(ctx, slog.LevelWarn, "the runner scope changed; the pool admits no new work until it connects again",
				slog.String("component", "poolscope"), slog.String("event", "poolscope.admission_stopped"))
		}
		return ErrScopeChanged
	}
	return nil
}
