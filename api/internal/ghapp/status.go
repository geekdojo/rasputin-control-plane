package ghapp

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// checkBound bounds one Status: its store read and the calls an issuance
// makes.
const checkBound = 20 * time.Second

// RunsOn are the runs-on values a workflow uses for the bound scale sets:
// Private is the private set's label, set in repository scope or with a
// private group; Public is the public set's expression (proto.PoolRunsOn),
// set with a public group.
type RunsOn struct {
	Private string `json:"private,omitempty"`
	Public  string `json:"public,omitempty"`
}

// StatusView is appID's binding as the Connect step shows it, with the
// statements the step shows before a choice and the release switch for
// public groups. Check is what an issuance would refuse now, nil when it
// would issue; the endpoint maps it as it maps a bind's error.
type StatusView struct {
	Bound                     bool            `json:"bound"`
	Binding                   *Binding        `json:"binding,omitempty"`
	RunsOn                    RunsOn          `json:"runsOn"`
	Statements                SetupStatements `json:"statements"`
	PublicRepositoriesEnabled bool            `json:"publicRepositoriesEnabled"`
	Check                     error           `json:"-"`
}

// Status reports appID's binding, never its key, and checks it exactly as
// Issue does (mintChecked): it makes no App or anonymous call, so it agrees
// with Issue (F-1233-02). The token it mints is destroyed. Only a grant, app
// or store failure is an error; every check's refusal is Check.
func (s *Service) Status(ctx context.Context, appID string) (StatusView, error) {
	ctx, cancel := context.WithTimeout(ctx, checkBound)
	defer cancel()
	ref, err := s.grantedRef(ctx, appID)
	if err != nil {
		return StatusView{}, err
	}
	d, found, err := s.load(ctx, ref)
	if err != nil {
		return StatusView{}, err
	}
	v := StatusView{Statements: Statements(), PublicRepositoriesEnabled: s.d.PublicRepositories}
	if !found {
		return v, nil
	}
	defer d.destroy()
	v.Bound, v.RunsOn = true, runsOn(d)
	m, sc, err := s.mintChecked(ctx, d)
	b := d.binding(sc)
	v.Binding = &b
	if err != nil {
		v.Check = err
		attrs := []slog.Attr{slog.String("component", "ghapp"), slog.String("event", "ghapp.status_refused"), slog.String("app_id", appID)}
		var se *ScopeError
		var ge *GitHubError
		switch {
		case errors.As(err, &se):
			attrs = append(attrs, se.LogAttrs()...)
		case errors.As(err, &ge):
			attrs = append(attrs, ge.LogAttrs()...)
		default:
			attrs = append(attrs, slog.String("err", err.Error()))
		}
		s.d.Log.LogAttrs(ctx, slog.LevelInfo, "GitHub App binding would not issue a token", attrs...)
		return v, nil
	}
	m.Token.Destroy()
	s.d.Log.LogAttrs(ctx, slog.LevelDebug, "GitHub App binding checked",
		slog.String("component", "ghapp"), slog.String("event", "ghapp.status_checked"), slog.String("app_id", appID))
	return v, nil
}

// runsOn are d's runs-on values.
func runsOn(d document) RunsOn {
	var r RunsOn
	if d.Scope == ScopeRepository || d.PrivateGroupID != 0 {
		r.Private = d.ScaleSetName
	}
	if d.PublicGroupID != 0 {
		r.Public = proto.PoolRunsOn(proto.PublicScaleSetName(d.ScaleSetName))
	}
	return r
}
